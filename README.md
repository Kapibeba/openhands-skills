# OpenHands Skills

An OpenHands marketplace repository with 151 skills.

## Add to OpenHands

1. Open OpenHands (`app.all-hands.dev`) and go to `Settings` / `Customize` -> `Skills`.
2. In `Marketplaces`, choose `+ Add Repository`.
3. Repository URL: `https://github.com/Kapibeba/openhands-skills`
4. Ref: `main`
5. Repository path: leave empty.
6. Save. The skills appear in the Skills table; enable the ones you need.

The marketplace manifest is at `.plugin/marketplace.json`.

## Structure

```text
.
├── .plugin/
│   └── marketplace.json
├── skills/
│   ├── <skill-name>/
│   │   ├── SKILL.md
│   │   └── references/, scripts/, assets/ ...
│   └── ...
└── README.md
```

## Notes

- Skills are packaged as provided in the source archive; their contents were not edited.
- Duplicate copies from the archive were removed.
- Two skills shared the internal name `reverse-engineering-tools`; they were renamed to
  `reverse-engineering-acgs` and `reverse-engineering-desktop` so both can be loaded.
- Review skills before enabling them. Some contain offensive-security or game-security tooling.
