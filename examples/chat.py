"""Run against an installed Ollama model using only synthetic prompts and observations."""

import sys
from contextlib import ExitStack

from umbracheck_ai.chat import Conversation, open_source
from umbracheck_ai.chat_model import Assistant


def main(name: str) -> None:
    with ExitStack() as stack:
        db, scope, _ = open_source(stack, None, None)
        bot = Assistant("ollama", name)
        c = Conversation(db, scope, bot)
        before = db.head()
        c.reply("In one sentence, explain why the sky looks blue.")
        c.reply("Rewrite your answer for a ten-year-old.")
        if len(bot.history) != 4 or not all(m["content"].strip() for m in bot.history):
            raise RuntimeError("Expected two general chat replies")
        investigation = c.reply("Investigate #7")
        if "#5, #6, #7" not in investigation or len(bot.history) != 4:
            raise RuntimeError("Missing local evidence or unexpected model call")
        if db.head() != before:
            raise RuntimeError("Unexpected change to evidence")
        # Exercise the second wire format against the same local model, without credentials.
        gateway = Assistant("custom", name, base_url="http://127.0.0.1:11434/v1")
        c.switch(gateway)
        if bot.history or gateway.history:
            raise RuntimeError("A provider switch retained general messages")
        c.reply("Describe the color green briefly.")
        if len(gateway.history) != 2 or not gateway.history[-1]["content"].strip():
            raise RuntimeError("Expected a reply over the compatible endpoint")
        if db.head() != before:
            raise RuntimeError("Unexpected change to evidence after switching")
        # Never echo arbitrary model output into a CI command stream or published summary.
        print("## UmbraCheck AI · general chat and security review\n")
        print(
            "The local model completed two conversation turns. A follow-up investigation "
            "cited records #5, #6 and #7 without changing the ledger or general model history. "
            "Switching to Custom cleared the session and the same model also answered via "
            "the OpenAI-compatible chat endpoint. This checks integration only, not answer quality."
        )


if __name__ == "__main__":
    main(sys.argv[1])
