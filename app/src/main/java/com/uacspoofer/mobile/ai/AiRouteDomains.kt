package com.uacspoofer.mobile.ai

object AiRouteDomains {
    val RULES: List<String> = listOf(
        // OpenAI / ChatGPT / Sora
        "domain:openai.com",
        "domain:chatgpt.com",
        "domain:oaistatic.com",
        "domain:oaiusercontent.com",
        "domain:sora.com",
        "domain:openai.org",
        // Anthropic
        "domain:claude.ai",
        "domain:anthropic.com",
        "full:gemini.google.com",
        "full:aistudio.google.com",
        "full:makersuite.google.com",
        "full:bard.google.com",
        "full:generativelanguage.googleapis.com",
        "full:alkalimakersuite-pa.clients6.google.com",
        "full:proactivebackend-pa.googleapis.com",
        // Other assistants that apply the same datacenter policy
        "domain:perplexity.ai",
        "domain:x.ai",
        "domain:grok.com",
        "domain:mistral.ai",
        "domain:deepseek.com",
        "domain:poe.com",
        "domain:meta.ai",
        "full:copilot.microsoft.com",
        "domain:githubcopilot.com",
    )

    val REACHABILITY_PROBES: List<String> = listOf(
        "https://chatgpt.com/cdn-cgi/trace",
        "https://gemini.google.com/robots.txt",
    )
}
