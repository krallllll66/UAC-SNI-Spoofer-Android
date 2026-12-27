package com.uacspoofer.desktop.net.tunnel

import java.io.File
import java.io.IOException
import java.security.SecureRandom
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject

internal class TunnelClient(
    private val program: File,
    private val needed: List<File> = listOf(program, File(program.absoluteFile.parentFile, "wintun.dll")),
    private val startProgram: (File, String) -> StartOutcome = ShellStart(),
    private val checkCommand: (Int, Int) -> List<String> = { index, seconds -> listOf(program.absolutePath, "check", "$index", "$seconds") },
    private val otherVpn: () -> Boolean = { false },
    private val times: Times = Times(),
    private val log: (String) -> Unit,
    private val onTrouble: (TunnelProblem) -> Unit,
    private val onWake: () -> Unit = {},
) : TunnelControl {
    data class Times(
        val readyMs: Long = 60_000,
        val startMs: Long = 35_000,
        val answerMs: Long = 10_000,
        val aliveMs: Long = 5_000,
        val checkExtraMs: Long = 2_000,
        val sleepMs: Long = 20_000,
    )

    private class Answer(val kind: String, val json: JSONObject)

    private inner class Session(val pipe: PipeServer, val process: HelperProcess) {
        val answers = LinkedBlockingQueue<Answer>()

        var asked = false
        var up = false
        var ended = false

        var splits = false

        var split: Split? = null

        fun read() {
            while (true) {
                val line = runCatching { pipe.readLine() }.getOrNull() ?: break
                val json = try {
                    JSONObject(line)
                } catch (_: JSONException) {
                    log("helper sent an unreadable line")
                    continue
                }
                val kind = json.optString("is")
                if (kind == "log") {
                    log(json.optString("text"))
                    continue
                }
                if (kind == "failed") log("failed at ${json.optString("step")} ${json.optInt("code")}: ${json.optString("text")}")
                val trouble = synchronized(state) {
                    if (kind == "failed" && !asked) up.also { up = false } else false.also { answers += Answer(kind, json) }
                }
                if (trouble) onTrouble(problemOf(json))
            }
            val lost = synchronized(state) {
                ended = true
                if (session === this) session = null
                answers += Answer(END, JSONObject())
                up && !asked
            }
            pipe.close()
            log("helper has ended${process.exitCode()?.let { " with code $it" }.orEmpty()}")
            process.close()
            if (lost) onTrouble(TunnelProblem.LOST)
        }

        fun sendAlive() {
            var last = System.nanoTime()
            while (true) {
                Thread.sleep(times.aliveMs)
                if (synchronized(state) { ended }) return
                val now = System.nanoTime()
                if ((now - last) / 1_000_000 > times.sleepMs) onWake()
                last = now
                // A helper that does not read any more is as good as gone.
                if (!pipe.writeLine("""{"do":"alive"}""")) return pipe.close()
            }
        }
    }

    private val state = Any()
    private var session: Session? = null
    private var closed = false

    private var index = 0

    override val ready: Boolean get() = synchronized(state) { session != null }

    override val splits: Boolean get() = synchronized(state) { session?.splits == true }

    private val launching = Any()

    override fun launch(): TunnelProblem? = synchronized(launching) { launchNow() }

    private fun launchNow(): TunnelProblem? {
        if (synchronized(state) { closed }) return TunnelProblem.FAILED
        if (ready) return null
        needed.firstOrNull { !it.isFile }?.let {
            log("${it.name} is missing")
            return TunnelProblem.MISSING
        }
        val name = "uac-tunnel-" + ByteArray(16).also { SecureRandom().nextBytes(it) }.joinToString("") { "%02x".format(it) }
        val pipe = try {
            PipeServer(name)
        } catch (error: IOException) {
            log(error.message.orEmpty())
            return TunnelProblem.FAILED
        }
        val started = when (val outcome = startProgram(program, "run ${ProcessHandle.current().pid()} $name")) {
            is StartOutcome.Started -> outcome.process
            is StartOutcome.Refused -> {
                pipe.close()
                log("Windows did not start the helper: ${outcome.code}")
                // The antivirus may have taken it away in this very moment.
                if (needed.any { !it.isFile }) return TunnelProblem.MISSING
                return if (outcome.problem == TunnelProblem.MISSING) TunnelProblem.FAILED else outcome.problem
            }
        }
        val deadline = System.nanoTime() + times.readyMs * 1_000_000
        val problem = connect(pipe, started, deadline)
        if (problem != null) {
            pipe.close()
            started.close()
            return problem
        }
        val next = Session(pipe, started)
        synchronized(state) { next.asked = true }
        thread("uac-tunnel-read", next::read)
        val hello = next.await(setOf("ready"), deadline) { false }
        val good = hello?.kind == "ready" && hello.json.optInt("version") == PROTOCOL
        synchronized(state) {
            next.asked = false
            next.splits = hello?.json?.optBoolean("split") == true
            if (good && !next.ended && !closed) session = next
        }
        if (!ready) {
            log("helper did not get ready: ${hello?.kind ?: "no answer"}")
            pipe.close()
            return TunnelProblem.FAILED
        }
        thread("uac-tunnel-alive", next::sendAlive)
        return null
    }

    private fun connect(pipe: PipeServer, process: HelperProcess, deadline: Long): TunnelProblem? {
        while (System.nanoTime() < deadline) {
            if (pipe.accept(STEP_MS.toInt())) {
                if (pipe.clientProcessId() == process.pid) return null
                log("a stranger came to the pipe")
                pipe.reject()
            }
            process.exitCode()?.let { code ->
                log("helper ended at once with code $code")
                return when (code) {
                    NOT_ADMINISTRATOR -> TunnelProblem.NO_ADMIN
                    NO_WAY_TO_APP, NO_WAY_TO_PIPE -> TunnelProblem.FAILED
                    else -> TunnelProblem.BLOCKED
                }
            }
        }
        log("helper did not connect")
        return TunnelProblem.FAILED
    }

    private fun Session.await(kinds: Set<String>, deadline: Long, cancelled: () -> Boolean): Answer? {
        while (System.nanoTime() < deadline && !cancelled()) {
            val answer = answers.poll(STEP_MS, TimeUnit.MILLISECONDS) ?: continue
            if (answer.kind in kinds || answer.kind == END) return answer
        }
        return null
    }

    private fun ask(line: JSONObject, kinds: Set<String>, limitMs: Long, cancelled: () -> Boolean = { false }): Answer? {
        val now = synchronized(state) {
            val now = session ?: return Answer(END, JSONObject())
            now.answers.clear()
            now.asked = true
            now
        }
        try {
            if (!now.pipe.writeLine(line.toString())) now.pipe.close()
            val answer = now.await(kinds, System.nanoTime() + limitMs * 1_000_000, cancelled)
            when {
                answer != null -> synchronized(state) { now.up = answer.kind == "up" || answer.kind == "held" }
                cancelled() -> Unit
                else -> {
                    log("no answer to ${line.optString("do")}, letting the helper go")
                    now.pipe.close()
                }
            }
            return answer
        } finally {
            val missed = synchronized(state) {
                now.asked = false
                if (now.up) now.answers.firstOrNull { it.kind == "failed" || it.kind == END }?.also { now.up = false } else null
            }
            if (missed != null) onTrouble(if (missed.kind == END) TunnelProblem.LOST else problemOf(missed.json))
        }
    }

    private fun words(what: String, order: TunnelOrder) =
        JSONObject().put("do", what).put("socks", order.socksPort).put("udp", order.udp.word)
            .put("split", words(order.split))

    private fun words(split: Split) = JSONObject().put("mode", split.mode.word).put("apps", JSONArray(split.apps))

    private fun confirmed(split: Split?) = synchronized(state) { session?.split = split }

    private fun limitFor(split: Split) = if (synchronized(state) { session?.split } == split) times.answerMs else times.startMs

    @Synchronized
    override fun start(order: TunnelOrder, cancelled: () -> Boolean): TunnelResult {
        val answer = ask(words("start", order).put("own", JSONArray(order.own)), UP, times.startMs, cancelled)
        confirmed(if (answer?.kind == "up") order.split else null)
        return when (answer?.kind) {
            "up" -> {
                index = answer.json.optInt("index")
                TunnelResult.Up
            }
            "failed" -> TunnelResult.Failed(problemOf(answer.json))
            END -> TunnelResult.Failed(TunnelProblem.LOST)
            else -> if (cancelled()) TunnelResult.Cancelled else TunnelResult.Failed(TunnelProblem.FAILED)
        }
    }

    @Synchronized
    override fun hold(split: Split?, cancelled: () -> Boolean): Boolean {
        val line = JSONObject().put("do", "hold")
        split?.let { line.put("split", words(it)) }
        val held = ask(line, setOf("held", "failed"), split?.let(::limitFor) ?: times.answerMs, cancelled)?.kind == "held"
        if (split != null) confirmed(if (held) split else null)
        return held
    }

    @Synchronized
    override fun flow(order: TunnelOrder, cancelled: () -> Boolean): Boolean {
        val up = ask(words("flow", order), UP, limitFor(order.split), cancelled)?.kind == "up"
        confirmed(if (up) order.split else null)
        return up
    }

    @Synchronized
    override fun stop() {
        ask(JSONObject().put("do", "stop"), setOf("down"), times.startMs)
        confirmed(null)
    }

    override fun check(seconds: Int, cancelled: () -> Boolean): CheckResult {
        val process = try {
            ProcessBuilder(checkCommand(index, seconds)).redirectErrorStream(true).start()
        } catch (error: IOException) {
            log("check could not start: ${error.message}")
            return CheckResult.NO_PAGE
        }
        var deadline = System.nanoTime() + (seconds * 1_000L + times.checkExtraMs) * 1_000_000
        while (!process.waitFor(STEP_MS, TimeUnit.MILLISECONDS)) {
            val asked = System.nanoTime()
            val over = cancelled()
            deadline += System.nanoTime() - asked
            if (!over && !process.isAlive) break
            if (over || System.nanoTime() > deadline) {
                process.destroyForcibly()
                log("check was ended without a result")
                return CheckResult.NO_PAGE
            }
        }
        if (process.exitValue() == 0) return CheckResult.GOOD
        val answer = process.inputStream.bufferedReader().readLine().orEmpty()
        log("check: ${answer.take(300)}")
        val step = runCatching { JSONObject(answer).optString("step") }.getOrNull()
        return if (step == "route") CheckResult.ELSEWHERE else CheckResult.NO_PAGE
    }

    private fun problemOf(failed: JSONObject): TunnelProblem = when {
        failed.optString("step") == "wintun" -> if (needed.all { it.isFile }) TunnelProblem.BLOCKED else TunnelProblem.MISSING
        otherVpn() -> TunnelProblem.OTHER_VPN
        else -> TunnelProblem.FAILED
    }

    override fun close() {
        val last = synchronized(state) {
            closed = true
            session?.also { it.up = false }
        } ?: return
        last.pipe.writeLine("""{"do":"quit"}""", CLOSING_MS.toInt())
        val deadline = System.nanoTime() + CLOSING_MS * 1_000_000
        while (System.nanoTime() < deadline && !synchronized(state) { last.ended }) Thread.sleep(20)
        last.pipe.close()
    }

    private fun thread(name: String, block: () -> Unit) = Thread(block, name).apply { isDaemon = true }.start()

    private companion object {
        const val PROTOCOL = 1
        const val NO_WAY_TO_APP = 3
        const val NO_WAY_TO_PIPE = 4
        const val NOT_ADMINISTRATOR = 5
        const val END = "\u0000end"
        const val STEP_MS = 50L
        const val CLOSING_MS = 2_000L
        val UP = setOf("up", "failed")
    }
}
