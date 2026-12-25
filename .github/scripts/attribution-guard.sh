#!/usr/bin/env bash
# attribution-guard (Jordan 2026-11-19): fail a change that credits an AI/agent or carries someone else's identity.
# Run inside a full checkout (fetch-depth 0). Inputs (env):
#   EVENT       pull_request | push
#   BASE HEAD   shas; commits judged are BASE..HEAD (push to a new branch: BASE is empty or all zeros, only HEAD is judged;
#               push with a BASE that is not in the checkout, i.e. a force-push: every commit reachable from HEAD is judged)
#   TITLE BODY PR_AUTHOR HEAD_REF   pull_request only
#   PERSONA_LIST  non-public list of persona names and agent ids (newline or comma separated), from an Actions secret.
#                 An entry holding a '-', '_' or digit is an id (matched as a token anywhere); any other entry is a name,
#                 matched only in attribution contexts: "(Name, YYYY-MM", a line starting "Name:", "by Name", a trailing
#                 "-- Name". Applied to the title, body, commit messages and every ADDED line of BASE..HEAD.
#                 The list and the matched text are never printed: a finding names the place (file:line), not the name.
#   IS_FORK       pull_request only; "true" for a fork PR (GitHub gives it no secrets)
#   Missing list: a push, or a pull request from this repository, dies (exit 2); a fork or dependabot/renovate pull request
#   (no secrets by design) passes the persona check with a warning, and the push to main judges it after the merge.
# Fails closed: a git error, a missing sha or an empty range is an error (exit 2), never a pass; so is a pull request whose base
# is not in the checkout.
set -u -o pipefail
export LC_ALL=C.UTF-8
EVENT="${EVENT:-pull_request}"
ZERO=0000000000000000000000000000000000000000
JORDAN_NAME='Jordan Allen Lewis'
JORDAN_RE='^(42820601\+jordanallenlewis@users\.noreply\.github\.com|jordanallenlewis@gmail\.com)$'
COMMITTER_OK_RE='^(42820601\+jordanallenlewis@users\.noreply\.github\.com|jordanallenlewis@gmail\.com|noreply@github\.com)$'
TRAILER='^[[:space:]]*(Agent|Requested-by|Co-authored-by|Claude-Session|Generated-by)[[:space:]]*:|^[[:space:]]*Signed-off-by[[:space:]]*:.*(claude|anthropic|agent|trinity|hq-)'
OTHER='generated (with|by)[^a-z]{0,6}(claude|anthropic|chatgpt|codex|gemini|copilot)|signed-off-by[[:space:]]*:[[:space:]]*(claude|anthropic)|claude\.ai/code|claude\.com/claude-code|noreply@anthropic\.com'
EMOJI='🤖'
# Pushed dependabot/renovate merges (GitHub web squash): bot author, committer noreply@github.com, and GitHub's own co-author line for the bot.
BOT_AUTHOR_RE='^(49699333\+dependabot\[bot\]|29139614\+renovate\[bot\])@users\.noreply\.github\.com$'
BOT_COAUTHOR_RE='^Co-authored-by: (dependabot\[bot\] <49699333\+dependabot\[bot\]@users\.noreply\.github\.com>|renovate\[bot\] <29139614\+renovate\[bot\]@users\.noreply\.github\.com>)$'
IDENT='(@agent\.local|^hq-[a-z0-9_.-]*@|^trinity-agent@|\[bot\]@|noreply@anthropic\.com)'
# agent/ai/bot/gpt are matched with (^|[^a-z])...([^a-z]|$), not \b: \b treats _ and digits as word characters (build_agent, agent2, ci_bot, ai_helper), but must not hit agency or reagent
NAME_BAD='(claude|anthropic|(^|[^a-z])agent([^a-z]|$)|(^|[^a-z])hq-|trinity|codex|copilot|gemini|(^|[^a-z])gpt|(^|[^a-z])ai([^a-z]|$)|(^|[^a-z])bot([^a-z]|$))'
fail=0
bad() { echo "::error::attribution-guard: $1"; fail=1; }
die() { echo "::error::attribution-guard: $1"; exit 2; }

# Greps read a here-string, never a pipe: under pipefail a pipe into grep -q can die of SIGPIPE on large text and skip the match.
scan() { # $1 label, stdin text
  local t
  t=$(cat)
  grep -Eiq "$TRAILER" <<< "$t" && bad "$1 has an Agent:/Requested-by:/Co-authored-by:/Claude-Session:/Generated-by: line or a Signed-off-by line naming an agent"
  grep -Eiq "$OTHER" <<< "$t" && bad "$1 credits an AI (Generated with/by Claude, Signed-off-by Claude, claude.ai/code link, noreply@anthropic.com)"
  grep -Fq "$EMOJI" <<< "$t" && bad "$1 carries the robot emoji used as AI credit"
  persona_scan_text "$1" "$t"
  return 0
}

# --- persona names and agent ids (list is non-public, see header) ---
PERSONA_LIST="${PERSONA_LIST:-}"
persona_on=0; NAME_CTX=''; ID_RE=''
entries=$(tr ',\r' '\n\n' <<< "$PERSONA_LIST" | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' | grep -v '^$' || true)
if [ -n "$entries" ]; then
  while IFS= read -r e; do
    [[ "$e" =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] || die "PERSONA_LIST has an entry that is not letters, digits, - or _ (entry hidden)"
    if [[ "$e" =~ [-_0-9] ]]; then
      ID_RE+="${ID_RE:+|}$e"
    else
      NAME_CTX+="${NAME_CTX:+|}$e"
    fi
  done <<< "$entries"
  persona_on=1
fi
if [ -n "$NAME_CTX" ]; then
  N="($NAME_CTX)"
  # a name only counts in an attribution context; ordinary prose using the same word passes
  NAME_RE="\\($N,[[:space:]]*[0-9]{4}-[0-9]{2}|^[[:space:]/#*>+-]*$N:([[:space:]]|\$)|(^|[^[:alnum:]_])[Bb]y[[:space:]]+$N([^[:alnum:]_]|\$)|(--|—|–)[[:space:]]*$N[[:space:]]*\$"
fi
[ -z "$ID_RE" ] || ID_TOKEN_RE="(^|[^[:alnum:]_-])($ID_RE)([^[:alnum:]_-]|\$)"

persona_hit() { # $1 text; returns 0 on a hit
  { [ -n "$NAME_CTX" ] && grep -Eq "$NAME_RE" <<< "$1"; } && return 0
  { [ -n "$ID_RE" ] && grep -Eiq "$ID_TOKEN_RE" <<< "$1"; } && return 0
  return 1
}
persona_scan_text() { # $1 label, $2 text: report the line number only
  [ "$persona_on" = 1 ] || return 0
  local i=0 l
  while IFS= read -r l || [ -n "$l" ]; do
    i=$((i+1))
    persona_hit "$l" && bad "$1 line $i carries a persona name or agent id from the non-public list (text hidden)"
  done <<< "$2"
  return 0
}

[ "$EVENT" = pull_request ] || [ "$EVENT" = push ] || die "unknown EVENT '$EVENT'"
HEAD="${HEAD:-}"
[ -n "$HEAD" ] || die "HEAD sha is empty"
git rev-parse --verify -q "${HEAD}^{commit}" >/dev/null || die "head commit $HEAD is not in the checkout"

if [ "$EVENT" = pull_request ]; then
  scan "PR title" <<< "${TITLE:-}"
  scan "PR body" <<< "${BODY:-}"
fi

BASE="${BASE:-}"
if [ -z "$BASE" ] || [ "$BASE" = "$ZERO" ]; then
  [ "$EVENT" = push ] || die "base sha is empty on a pull request"
  echo "attribution-guard: no previous sha (new branch); judging the head commit only"
  commits=$(git rev-parse "$HEAD") || die "cannot resolve head"
else
  if git rev-parse --verify -q "${BASE}^{commit}" >/dev/null; then
    commits=$(git rev-list "${BASE}..${HEAD}") || die "git rev-list ${BASE}..${HEAD} failed"
  else
    # A force-push (history rewrite) leaves the old tip out of the checkout. On a push only, judge every commit
    # reachable from HEAD, so the rewritten history is held to the same markers. A pull request still dies here.
    [ "$EVENT" = push ] || die "base commit $BASE is not in the checkout (unreachable); refusing to pass"
    # a shallow checkout would silently judge part of the history: refuse
    [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = false ] || die "base commit $BASE is unreachable and the checkout is shallow (or unreadable); cannot judge the full history"
    commits=$(git rev-list "$HEAD") || die "git rev-list ${HEAD} failed"
    echo "attribution-guard: base unreachable (force-push): judging full history, $(grep -c . <<< "$commits") commits"
  fi
fi
[ -n "$commits" ] || die "no commits in ${BASE:-none}..${HEAD}: an empty range is an error, not a pass"

# dependabot PRs are exempt as PRs (hq-automerge squashes them as Jordan); every other change is judged per commit
dep=0
case "${PR_AUTHOR:-}" in dependabot*|renovate*) dep=1 ;; esac
case "${HEAD_REF:-}" in dependabot/*|renovate/*) dep=1 ;; esac

# Persona list missing. A push, or a pull request from this repository, fails closed. A fork or dependabot/renovate pull request
# gets no secrets by design: it is not blocked for that, and the push to main judges the merged change.
if [ "$persona_on" = 0 ]; then
  if [ "$EVENT" = pull_request ] && { [ "${IS_FORK:-}" = true ] || [ "$dep" = 1 ]; }; then
    echo "::warning::attribution-guard: persona list unavailable for this fork/bot pull request; persona names are not checked here (the push to main checks them)"
  else
    die "persona list (PERSONA_LIST, the ATTRIBUTION_PERSONAS secret) is empty or missing; refusing to pass without it"
  fi
else
  # every line ADDED by BASE..HEAD (whole tree of HEAD when there is no usable base). Path:line goes to meta, text to body, same line numbers.
  if [ -n "$BASE" ] && [ "$BASE" != "$ZERO" ] && git rev-parse --verify -q "${BASE}^{commit}" >/dev/null; then dfrom=$BASE; else dfrom=$(git hash-object -t tree /dev/null); fi
  dtmp=$(mktemp -d) || die "mktemp failed"
  git -c core.quotepath=off diff -U0 --no-color --no-ext-diff --no-renames --diff-filter=AM "$dfrom" "$HEAD" -- > "$dtmp/diff" || die "git diff $dfrom..$HEAD failed"
  awk -v meta="$dtmp/meta" -v body="$dtmp/body" '
    /^\+\+\+ / { f=substr($0,7); if ($0=="+++ /dev/null") f=""; next }
    /^--- / { next }
    /^@@ / { match($0,/\+[0-9]+/); ln=substr($0,RSTART+1,RLENGTH-1)+0; next }
    /^\+/ { print f ":" ln > meta; print substr($0,2) > body; ln++ }
  ' "$dtmp/diff" || die "cannot read the diff"
  if [ -s "$dtmp/body" ]; then
    hits=""
    if [ -n "$NAME_CTX" ]; then hits+=$(grep -En "$NAME_RE" "$dtmp/body" | cut -d: -f1; true); hits+=$'\n'; fi
    if [ -n "$ID_RE" ]; then hits+=$(grep -Ein "$ID_TOKEN_RE" "$dtmp/body" | cut -d: -f1; true); fi
    for h in $(grep -E '^[0-9]+$' <<< "$hits" | sort -un); do
      bad "added line $(sed -n "${h}p" "$dtmp/meta") carries a persona name or agent id from the non-public list (text hidden)"
    done
  fi
  rm -rf "$dtmp"
fi

n=0
for c in $commits; do
  n=$((n+1))
  s=$(git log -1 --format=%h "$c") || die "git log failed for $c"
  msg=$(git log -1 --format=%B "$c") || die "git log failed for $c"
  an=$(git log -1 --format=%an "$c") || die "git log failed for $c"
  ae=$(git log -1 --format=%ae "$c") || die "git log failed for $c"
  cn=$(git log -1 --format=%cn "$c") || die "git log failed for $c"
  ce=$(git log -1 --format=%ce "$c") || die "git log failed for $c"
  scanmsg=$msg
  botmerge=0
  if [ "$EVENT" = push ]; then
    # drop only GitHub's exact co-author line for the bot addresses; any other co-author line stays and fails
    scanmsg=$(grep -aEv "$BOT_COAUTHOR_RE" <<< "$msg"; true)
    if grep -Eq "$BOT_AUTHOR_RE" <<< "$ae" && [ "$ce" = noreply@github.com ]; then botmerge=1; fi
  fi
  scan "commit $s message" <<< "$scanmsg"
  # a bot merge on a push (exact bot author email, committer noreply@github.com) skips the identity checks below
  [ "$botmerge" = 0 ] || continue
  [ "$dep" = 0 ] || continue
  grep -Eiq "$IDENT" <<< "$ae" && bad "commit $s author is an agent/bot identity ($ae)"
  grep -Eiq "$IDENT" <<< "$ce" && bad "commit $s committer is an agent/bot identity ($ce)"
  grep -Eiq "$NAME_BAD" <<< "$an" && bad "commit $s author name looks like an agent or bot ($an)"
  grep -Eiq "$NAME_BAD" <<< "$cn" && bad "commit $s committer name looks like an agent or bot ($cn)"
  # Jordan's own PRs: every commit is authored and committed as him (name and email)
  if [ "$EVENT" = pull_request ] && [ "${PR_AUTHOR:-}" = "jordanallenlewis" ]; then
    grep -Eq "$JORDAN_RE" <<< "$ae" || bad "commit $s author email is not jordanallenlewis ($ae)"
    grep -Eq "$COMMITTER_OK_RE" <<< "$ce" || bad "commit $s committer email is not jordanallenlewis ($ce)"
    [ "$an" = "$JORDAN_NAME" ] || bad "commit $s author name is not '$JORDAN_NAME' ($an)"
    if [ "$ce" = noreply@github.com ]; then
      [ "$cn" = GitHub ] || bad "commit $s committer name is not GitHub for a noreply@github.com committer ($cn)"
    else
      [ "$cn" = "$JORDAN_NAME" ] || bad "commit $s committer name is not '$JORDAN_NAME' ($cn)"
    fi
  fi
  # direct pushes: the email must be Jordan's or GitHub's; the name is only screened (the fleet bot commits as "Jordan Lewis")
  if [ "$EVENT" = push ]; then
    grep -Eq "$JORDAN_RE" <<< "$ae" || bad "commit $s on a push: author email is not jordanallenlewis ($ae)"
    grep -Eq "$COMMITTER_OK_RE" <<< "$ce" || bad "commit $s on a push: committer email is not jordanallenlewis ($ce)"
  fi
done
[ "$fail" = 0 ] && echo "attribution-guard: clean ($n commits judged)"
exit "$fail"
