package com.uacspoofer.mobile.auto

internal sealed interface AutoBatchOutcome<out R> {
    class Tested<R>(val results: List<R>) : AutoBatchOutcome<R>

    class NotStarted(val slow: Boolean) : AutoBatchOutcome<Nothing>
}

internal class AutoStartBudget(var failedStarts: Int = 0) {
    var started = false
        private set

    private val suspects = ArrayList<() -> Unit>()

    fun startedOnce() {
        started = true
        suspects.forEach { it() }
        suspects.clear()
    }

    fun blame(report: () -> Unit) {
        if (started) report() else suspects += report
    }

    companion object {
        const val MAX_FAILED_STARTS = 12
    }
}

internal suspend fun <T, R> testAutoBatch(
    batch: List<T>,
    budget: AutoStartBudget,
    rejected: (T) -> Unit,
    notRaced: (List<T>) -> Unit,
    test: suspend (List<T>) -> AutoBatchOutcome<R>,
): List<R> {
    if (batch.isEmpty()) return emptyList()
    return when (val outcome = test(batch)) {
        is AutoBatchOutcome.Tested -> {
            budget.startedOnce()
            outcome.results
        }
        is AutoBatchOutcome.NotStarted -> {
            budget.failedStarts++
            when {
                outcome.slow -> emptyList<R>().also { notRaced(batch) }
                batch.size == 1 -> emptyList<R>().also {
                    val server = batch.single()
                    notRaced(batch)
                    budget.blame { rejected(server) }
                }
                budget.failedStarts >= AutoStartBudget.MAX_FAILED_STARTS -> emptyList<R>().also { notRaced(batch) }
                else -> {
                    val half = batch.size / 2
                    testAutoBatch(batch.take(half), budget, rejected, notRaced, test) +
                        testAutoBatch(batch.drop(half), budget, rejected, notRaced, test)
                }
            }
        }
    }
}
