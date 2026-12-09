# Latchet agent kit

Give [the integration guide](AGENT.md) to your coding assistant, or load the
[Latchet Agent Skill](skills/latchet/SKILL.md). The assistant can integrate an
application and draft a policy; the network operator reviews and applies it.

To install the skill with its reference pages, scripts and service profiles,
unpack the skill archive into the directory your agent reads skills from. For
Claude Code that is `~/.claude/skills`:

```sh
mkdir -p ~/.claude/skills && curl -fsSL https://get.latchet.dev/latchet-skill.tar.gz | tar -xz -C ~/.claude/skills
```

The archive holds one `latchet/` directory. A single `SKILL.md` is not enough,
because it links to the reference pages next to it. In a checkout, point your
agent at `skills/latchet`; the scripts read the profiles from `profiles/` beside
`skills/`.
The scripts require Python 3.9 or newer.

The kit is [Apache-2.0 licensed](LICENSE-APACHE).
