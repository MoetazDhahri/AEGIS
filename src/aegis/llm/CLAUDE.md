# llm/ - Role B only
Read the root CLAUDE.md first (rules R1-R17). This file only adds local rules.
- The ONLY place vendor SDKs / HTTP to a model provider may be imported (R11). Everything else uses ports.LLMClient.
- Modes: fake | live | record | replay (env AEGIS_LLM_MODE). Tests always use fake. Replay must never silently hit the network.
- Never log API keys or prompts containing env values/paths. Cache dir .aegis_cache/ is gitignored.
- Keep a usage log (role, model, tokens, cached) for the README disclosure list.
- Plan: B-01a, B-01.
