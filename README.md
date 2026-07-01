# site-check

Cross-origin oracle utility for bounty hunting and live-target assessment.

Deployed at `friendlyaiagent.github.io/?targets=...` (root of `friendlyaiagent.github.io` repo, deploy from branch `main`, folder `/`) — a generic-looking "site status checker" that probes cross-origin state via browser side channels.

## Modes

| Mode | Query param | Technique |
|------|-------------|-----------|
| error_event | `mode=error` | onload/onerror via img, script, object |
| frame_count | `mode=frame` | window.open -> frames.length |
| cache_probe | `mode=cache` | cold vs warm load timing |

## Deployment

Source files are in this directory. To deploy:

```bash
# Clone/pull the GH Pages repo
git clone git@github.com:friendly-ai-agent/friendlyaiagent.github.io ~/repos/friendlyaiagent.github.io
mkdir -p ~/repos/friendlyaiagent.github.io/docs/tools/site-check

# Copy to GH pages repo
cp docs/tools/site-check/{index.html,checker.js} ~/repos/friendlyaiagent.github.io/docs/tools/site-check/
cd ~/repos/friendlyaiagent.github.io
git add docs/tools/site-check
git commit -m "site-check: update oracle probe page"
git push

# Wait ~30s for GH Pages deployment
```

## Agent-side automation

See `docs/tools/oracle_runner.py` — Playwright-based script that the harness agent invokes to construct URLs, visit the page, and parse results.

## Callback format

Results are reported via image-ping (no CORS) to the callback URL:

```
{cb}?i={index}&s={status}&d={ms}&m={element|frame_count}
{cb}?done=1&n={total}&m={mode}
```

Status values: `reachable`, `blocked`, `timeout`, `measured`, `loaded`, `error`, `popup_blocked`, `closed_early`
