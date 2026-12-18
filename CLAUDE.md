# Code style

- Casdoor code we do not touch gets no Go tests by obligation. All Kumi code, including a change made in place in a
  Casdoor function, has unit tests and, when it touches the database or the process, Testcontainers integration tests
  under `-tags 'integration kumi'` (`kagi/e2e`). A bug fixed in the engine gets the test that would have caught it (ADR 31).
- Keep comments sparse: only for genuinely non-obvious mechanics, not one per block.

# Frontend migration (`web-old` → `web`)

`web` is the shadcn/Tailwind rewrite of the antd frontend in `web-old`. Apart from
the UI layer, `web` should behave exactly like `web-old` — same validations, same
field formats, same conditions. When the two differ, `web-old` is the reference.

`web-old` is deprecated and read-only: never modify it (code or locales). New
features and fixes go into `web` only.

Not migrated on purpose:

- **AI assistant.** The `aiAssistantUrl` config, its header button and the iframe
  drawer (`Conf.AiAssistantUrl` / `renderAiAssistant()` in `web-old/src/App.js`,
  the `ai-assistant` entry of `WidgetItemTree`) are dropped. Do not port them.
- **Web3 providers.** The `Web3` category (MetaMask, Web3-Onboard) was removed
  from the backend and `web`. Do not port `web-old`'s wallet sign-in code.
