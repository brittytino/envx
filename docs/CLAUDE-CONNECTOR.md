# Connect Claude

envx is also a connector for Claude (a remote MCP server). Claude can then answer questions about your variables and look after them, with your rights and nothing more.

> *Which variables does shop have in dev but not in main?*
> *Look through this code and tell me which variables are missing in envx.*
> *Make a new SESSION_SECRET for stage.*
> *Who changed something in main this week?*

## Set up

**Claude on the web, desktop or phone:** *Settings → Connectors → Add custom connector*, and enter `https://env.example.com/mcp`. On a Team or Enterprise plan, an owner of the organization adds it first, then each person connects.

**Claude Code:**

```bash
claude mcp add --transport http envx https://env.example.com/mcp
```

Then type `/mcp` in Claude Code, and choose envx to sign in.

Your browser opens envx. You sign in as always, and decide what Claude may do:

| | |
|---|---|
| **Look only** | projects, environments, names of variables, what is missing, who changed what |
| **Look and change** | also set, copy, generate and delete variables |
| **Let it read values** | off unless you tick it. Values Claude reads become part of the conversation |

Claude can set, compare, copy and generate variables **without seeing the values that are there**. Most people never need the last one. If you tell Claude a value yourself, it is in the conversation, of course.

Claude on the web needs a public `https://` address. Claude Code also works with a server on your own network or computer.

## What keeps it safe

- Claude acts **as you**. It can't open what you can't open, and where main needs a second person, it can only file a request.
- Everything it does is in the activity log, marked *through Claude*.
- An organization decides for itself: *Console → Rules → Claude and other AI apps* allows it, limits it to names, or turns it off. That counts at once, also for existing connections.
- *Account → Claude and other AI apps* shows what is connected, and disconnects it.
- Only claude.ai and programs on the person's own computer can connect. To allow other websites, set `ENVX_APP_HOSTS=example.com,other.com` on the server.
- Text that others write into notes can try to mislead an AI. Look at what Claude wants to change before you allow it.
