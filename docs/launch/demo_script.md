# Demo script — 60-second screen recording

**Setup before recording:**
- Terminal open in the `demo-app/` directory
- Claude Code open in the same directory, `dpdp-privacy-review` and `privtrace-scan` and `privtrace-fix` skills enabled (via `/plugin install dhwani1608/PrivTrace`)
- Font size bumped for readability
- No notifications

---

## Script (target: 55–60 s)

### 0:00–0:05 — Hook (title card or voice-over)
> "DPDP obligations start May 2027. Here's how to check your app in 60 seconds."

### 0:05–0:12 — Type the question
In Claude Code, type:

```
is this app DPDP-ready?
```

*(Claude sees the open directory, triggers `dpdp-privacy-review` → reads the files)*

### 0:12–0:28 — Manual review output scrolls
Pause on the two most dramatic findings:

> `app/main.py:56` — `user.name`, `user.email`, `user.phone` sent to Gemini with no redaction  
> **DPDP-SEC-01 · Critical**

> `app/main.py:69–74` — DELETE endpoint removes Postgres row only; Redis + pgvector remain  
> **DPDP-ERA-01 · Critical**

*(Let it scroll — don't rush. The file:line format is the point.)*

### 0:28–0:35 — Run the scan
Type:

```
scan this repo
```

*(Claude triggers `privtrace-scan`, runs `uvx privtrace scan . --packs dpdp,security --no-ai`)*

Show the score header appearing:

```
Overall score: 6 / 100   Risk: Critical
```

### 0:35–0:48 — Fix
Type:

```
fix the findings
```

*(Claude triggers `privtrace-fix`. Show it editing `app/cache.py`, `app/main.py`, `app/config.py` — brief flashes of diffs)*

Pause on one diff for 2–3 seconds:

```diff
-    r.set(f"profile:{user_id}", json.dumps({...}))
+    r.set(f"profile:{user_id}", json.dumps({...}), ex=86400)
```

### 0:48–0:56 — Re-scan
*(Claude re-runs the scan automatically)*

Score header appears:

```
Overall score: 100 / 100   Risk: Low
```

Hold for 3 seconds.

### 0:56–1:00 — End card
> `pipx install privtrace`  
> `/plugin install dhwani1608/PrivTrace`  
> github.com/dhwani1608/PrivTrace

---

## Recording notes

- Keep the terminal font large enough that code is readable at 1080p
- Trim dead time between typing and response — it's fine to speed-ramp Claude's thinking
- The score going `6 → 100` is the moment; hold the camera there
- Caption the two findings on-screen if doing a voiceover-free cut
- Background music: none (keeps the focus on the code)
- Length target: exactly 60 s for TikTok/Reels; can extend to 90 s for YouTube/LinkedIn
