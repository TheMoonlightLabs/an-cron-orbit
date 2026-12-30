# Cron Orbit

A fast, zero-dependency Cloudflare Worker for parsing, explaining, and simulating 5-field cron expressions and standard `@macros`.

## Features
- **5-Field Cron & Macros**: Supports `*`, `*/step`, ranges (`a-b`, `a-b/step`), lists (`a,b,c`), `JAN-DEC`, `SUN-SAT`, and `@hourly`, `@daily`, `@weekly`, `@monthly`, `@yearly`.
- **Timezone-Aware Next Runs**: Simulate up to 50 upcoming executions in UTC or custom UTC offsets with inter-run gap calculations.
- **24-Hour Density Chart**: Visualize how many executions fire per hour of the day.
- **Dark / Light Mode**: Responsive mobile-first UI with zero external dependencies.

## API
- `GET /health` -> `{"ok":true}`
- `POST /api/cron` -> Accepts `{ "expression": "*/15 9-17 * * MON-FRI", "count": 10, "tzOffsetMinutes": 0 }` and returns parsed fields, human summary, density stats, and upcoming runs.