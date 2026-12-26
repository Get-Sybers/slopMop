#!/usr/bin/env bash
# Research lint: holds each folder under docs/research/ to docs/research/Template.
# Usage: researchlint.sh [root [folder...]]
set -euo pipefail
# Byte order, so the report is the same whatever the locale of the host.
export LC_ALL=C

cd "${1:-"$(dirname "$0")/.."}"
shift || true

research=docs/research
template="${research}/Template"
named=(framework.md incidents.md indicators.md tools.md)
log=cited-resources.md
report_form=report-YYYY-MM-DD-source.md
report_name='^report-[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])-[a-z0-9]+(-[a-z0-9]+)*\.md$'
# These folders are older than the template and are checked only when named.
legacy=' artex cairn decepticon nemesiis '
parts="What the victim sees|What caused it|Why|Visible to the victim|Condition and strength"
parts+="|Technique|In the framework's own folder"

# Wording that says a source was not reached.
noun='(hosts?|pages?|sites?|blogs?|posts?|papers?|advisor(y|ies)|reports?|sources?|primary|repositor(y|ies))'
state='(not reachable|unreachable|not read|not fetched|not retrieved|refused'
state+='|could not be (read|reached|fetched|retrieved|opened))'
unread="${noun} (that )?(is |was |were |are |remains? )?${state}|remains? unreachable|host-refused"
unread+='|refused by the proxy|[[:alnum:]-]+\.[[:alpha:]]{2,} refused|not read (in full|directly)'
unread+='|not read[;)]|search summar(y|ies)|read in full:?\*{0,2} no'

failures=0
fail() {
  echo "$1"
  failures=$((failures + 1))
}

# Each check prints "line message", with line 0 for the whole file.
report() {
  local f="$1" line text
  while read -r line text; do
    if [[ "${line}" == 0 ]]; then
      fail "${f}: ${text}"
    else
      fail "${f}:${line}: ${text}"
    fi
  done
}

# Fenced blocks are blanked and code spans removed, so line numbers hold.
unfenced() {
  awk '/^```/ {fenced = !fenced; print ""; next} {print fenced ? "" : $0}' "$1"
}
prose() {
  # shellcheck disable=SC2016 # the backticks are literal
  unfenced "$1" | sed -E 's/`[^`]*`//g'
}
sections() {
  unfenced "$1" | { grep -nE '^## ' || true; } | sed -E 's/[[:space:]]+$//'
}

check_files() {
  local dir="$1" f name
  for name in "${named[@]}" "${log}"; do
    [[ -f "${dir}/${name}" ]] || fail "${dir}/${name}: missing"
  done
  [[ "${dir}" != "${template}" || -f "${dir}/${report_form}" ]] || fail "${dir}/${report_form}: missing"
  while read -r f; do
    [[ -f "${f}" ]] || continue
    belongs "${dir}" "${f#"${dir}/"}" ||
      fail "${f}: not a file of the template; a report is named report-<YYYY-MM-DD>-<source>.md"
  done < <(git -c core.quotepath=off ls-files --cached --others --exclude-standard -- "${dir}" | sort)
}

belongs() {
  local dir="$1" name="$2"
  [[ " ${named[*]} ${log} " == *" ${name} "* ]] && return
  if [[ "${dir}" == "${template}" ]]; then
    [[ "${name}" == README.md || "${name}" == "${report_form}" ]]
  else
    [[ "${name}" =~ ${report_name} ]]
  fi
}

check_wording() {
  prose "$1" | { grep -niE "(^|[^[:alnum:]])(${unread})([^[:alnum:]]|\$)" || true; } |
    sed -E 's/^([0-9]+):.*/\1 says a source was not reached; a document names only sources that were read/'
}

check_placeholders() {
  prose "$1" | { grep -nE '\{\{|\}\}' || true; } |
    sed -E 's/^([0-9]+):.*/\1 a placeholder of the template is left/'
}

check_opening() {
  unfenced "$1" | awk '
    NR == 1 { if ($0 !~ /^# /) print 1, "the first line is not a title"; next }
    /^#/ { exit }
    /^[ \t]*$/ || /^---[ \t]*$/ { next }
    { opened = 1; exit }
    END { if (!opened) print 0, "no opening paragraph says what the document holds" }'
}

check_closing() {
  local last
  last="$(sections "$1" | cut -d: -f2- | tail -n 2 | paste -sd '|' -)"
  [[ "${last}" == '## Not confirmed|## Sources' ]] ||
    echo "0 does not close with '## Not confirmed' and '## Sources'"
}

check_skeleton() {
  local f="$1" want have line heading differs=0
  want="$(sections "$2" | cut -d: -f2-)"
  have="$(sections "${f}" | cut -d: -f2-)"
  [[ "${want}" != "${have}" ]] || return 0
  while read -r heading; do
    grep -qxF -- "${heading}" <<<"${have}" && continue
    echo "0 no section '${heading}'"
    differs=1
  done <<<"${want}"
  while IFS=: read -r line heading; do
    [[ -n "${line}" ]] || continue
    grep -qxF -- "${heading}" <<<"${want}" && continue
    echo "${line} section '${heading}' is not in the template"
    differs=1
  done < <(sections "${f}")
  ((differs)) || echo "0 sections are not in the order of the template"
}

# The numbers the Sources table of a document names.
source_numbers() {
  unfenced "$1" | awk '
    /^## / { inside = ($0 ~ /^## Sources[ \t]*$/); next }
    inside && /^\|/ {
      split($0, cell, "|"); c = cell[2]; gsub(/[ \t]/, "", c)
      if (c != "#" && c !~ /^:?-+:?$/) print NR, c
    }'
}

check_sources() {
  source_numbers "$1" | awk -v entries="$2" '
    { rows++ }
    $2 !~ /^[0-9]+$/ || $2 + 0 < 1 || $2 + 0 > entries + 0 {
      print $1, "row of Sources names no entry of cited-resources.md"
    }
    END { if (!rows) print 0, "Sources names no entry of cited-resources.md" }'
}

# The date in the name of a report is the date of an entry its Sources names.
check_report_date() {
  local f="$1" dates="$2" name date number
  name="${f##*/}"
  date="${name:7:10}"
  while read -r _ number; do
    grep -qxF -- "${number} ${date}" <<<"${dates}" && return
  done < <(source_numbers "${f}")
  echo "0 no entry its Sources names was posted on ${date}"
}

log_dates() {
  unfenced "$1" | awk '
    /^## / { number = $2 + 0 }
    /^\*\*Date:\*\* / { date = $2; sub(/\.$/, "", date); print number, date }'
}

check_log() {
  unfenced "$1" | awk -v template="$2" '
    function sentences(s) {
      gsub(/`[^`]*`/, "code", s)
      gsub(/(e\.g\.|i\.e\.|etc\.|vs\.|cf\.|Inc\.|Ltd\.|Corp\.)/, "", s)
      gsub(/(^|[^A-Za-z])[A-Z]\. /, " ", s)
      return gsub(/[.!?][])"*_]*[ \t]+/, " ", s)
    }
    function valid(name, line,   v) {
      v = line; sub(/^\*\*[^*]+\*\* ?/, "", v); sub(/[ \t]+$/, "", v)
      if (name == "Publisher") return v ~ /^.+\.$/
      if (name == "Date" || name == "Retrieved") {
        return v ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\.$/
      }
      if (name == "URL") return v ~ /^`https?:\/\/[^` ]+`$/
      if (name == "Standing") {
        return v ~ /^reported \(.+; read in full\)\.$/ || v ~ /^read in source \(.+\)\.$/
      }
      gsub(/`/, "", v)
      return length(v) == 64 && v ~ /^[0-9a-f]+$/
    }
    function close_entry(   n) {
      if (!entry) return
      if (fields < 4) print entry, "entry lacks **" want[fields + 1] ":**"
      n = sentences(body " ")
      if (body ~ /^[ \t]*$/) print entry, "entry has no summary"
      else if (n > 2) print entry, "summary has " n " sentences; at most two"
    }
    BEGIN { split("Publisher Date URL Standing", want, " ") }
    /^###/ { print NR, "an entry holds a summary and no part of its own"; next }
    /^## / {
      close_entry(); entry = NR; fields = 0; body = ""; count++
      if ($0 !~ /^## [0-9]+\. [^:]+: ./) print NR, "entry heading is not `## <n>. <publisher>: <title>`"
      else if ($2 + 0 != count) print NR, "entry is numbered " ($2 + 0) " where " count " follows"
      next
    }
    !entry || /^[ \t]*$/ || /^---[ \t]*$/ { next }
    /^\*\*[A-Za-z0-9-]+:\*\*/ {
      name = $0; sub(/^\*\*/, "", name); sub(/:\*\*.*/, "", name)
      if (fields < 4) {
        fields++
        if (name != want[fields]) {
          print NR, "**" name ":** stands where **" want[fields] ":** belongs"; next
        }
      } else if (name != "Retrieved" && name != "SHA-256") {
        print NR, "**" name ":** is no line of an entry"; next
      }
      if (!template && !valid(name, $0)) print NR, "**" name ":** is not in the form of the template"
      next
    }
    { body = body " " $0 }
    END { close_entry(); if (!count) print 0, "holds no entry" }' | sort -s -n -k1,1
}

check_entries() {
  unfenced "$1" | awk -v template="$2" -v parts="${parts}" '
    function close_entry(   i, held) {
      if (!entry) return
      for (i = 1; i <= total; i++) held += (i in seen)
      if (!held) print entry, "entry holds no table of parts"
      else for (i = 1; i <= total; i++) if (!(i in seen)) print entry, "entry has no part **" part[i] "**"
      entry = 0
    }
    BEGIN { total = split(parts, part, "|") }
    /^## / { close_entry(); inside = ($0 ~ /^## 1\. /); next }
    /^#### / { close_entry(); if (inside) { entry = NR; entries++; last = 0; split("", seen) } next }
    /^#/ { close_entry(); next }
    entry && /^\| \*\*/ {
      name = $0; sub(/^\| \*\*/, "", name); sub(/\*\*.*/, "", name)
      value = $0; sub(/^\| \*\*[^*]*\*\* *\| */, "", value); sub(/ *\|[ \t]*$/, "", value)
      at = 0
      for (i = 1; i <= total; i++) if (part[i] == name) at = i
      if (!at) { print NR, "**" name "** is no part of an entry"; next }
      if (at < last) print NR, "**" name "** is out of the order of section 4 of the rules"
      last = at; seen[at] = 1
      if (value == "") { print NR, "part **" name "** is empty"; next }
      low = tolower(value)
      if (template || low ~ /not known/) next
      if (at == 2 && value !~ /framework\.md|tools\.md/) {
        print NR, "**" name "** names neither framework.md nor tools.md"
      }
      if (at == 4 && low !~ /^`?(yes|no|only)([^a-z]|$)/) {
        print NR, "**" name "** does not begin with yes, no or only"
      }
      if (at == 5 && low !~ /(^|[^a-z])(strong|medium|weak)([^a-z]|$)/) {
        print NR, "**" name "** holds none of strong, medium and weak"
      }
      if (at == 6 && value !~ /T[0-9][0-9][0-9][0-9]/ && low !~ /(^|[^a-z])none([^a-z]|$)/) {
        print NR, "**" name "** holds neither an ATT&CK identifier nor none"
      }
    }
    END { close_entry(); if (!entries) print 0, "section 1 holds no entry" }'
}

# The header row of each table in the sections the pattern names. The pattern
# reaches awk through -v, which reads a backslash as an escape: it holds none.
table_headers() {
  unfenced "$1" | awk -v section="$2" '
    /^## / { inside = ($0 ~ section) }
    /^\|/ {
      run++
      if (inside && run == 2 && $0 ~ /^\|[ :|-]+\|[ \t]*$/) print line, header
      header = $0; line = NR; gsub(/[ \t]+/, " ", header); sub(/ $/, "", header)
      next
    }
    { run = 0 }'
}

check_tables() {
  local f="$1" want line header
  want="$(table_headers "$2" "$3" | head -n 1 | cut -d' ' -f2-)"
  while read -r line header; do
    [[ -z "${want}" || "${header}" == "${want}" ]] ||
      echo "${line} table does not carry the columns of the template: ${want}"
  done < <(table_headers "${f}" "$3")
}

check_folder() {
  local dir="$1" is_template=0 entries=0 dates="" f name is_named
  [[ "${dir}" != "${template}" ]] || is_template=1
  check_files "${dir}"
  if [[ -f "${dir}/${log}" ]]; then
    entries="$(sections "${dir}/${log}" | wc -l)"
    dates="$(log_dates "${dir}/${log}")"
  fi
  for f in "${dir}"/*.md; do
    name="${f##*/}"
    [[ -f "${f}" ]] || continue
    belongs "${dir}" "${name}" || continue
    report "${f}" < <(check_wording "${f}")
    ((is_template)) || report "${f}" < <(check_placeholders "${f}")
    [[ "${name}" != README.md ]] || continue
    report "${f}" < <(check_opening "${f}")
    if [[ "${name}" == "${log}" ]]; then
      report "${f}" < <(check_log "${f}" "${is_template}")
      continue
    fi
    is_named=0
    [[ " ${named[*]} " != *" ${name} "* ]] || is_named=1
    if ((is_template || ! is_named)); then
      report "${f}" < <(check_closing "${f}")
    elif [[ -f "${template}/${name}" ]]; then
      report "${f}" < <(check_skeleton "${f}" "${template}/${name}")
    fi
    ((is_template)) || report "${f}" < <(check_sources "${f}" "${entries}")
    ((is_template || is_named)) || report "${f}" < <(check_report_date "${f}" "${dates}")
    case "${name}" in
    indicators.md) report "${f}" < <(check_entries "${f}" "${is_template}") ;;
    tools.md) check_same_tables "${f}" '^## [0-9]+[.] ' ;;
    incidents.md) check_same_tables "${f}" '^## [0-9]+[.] Consolidated table' ;;
    *) ;;
    esac
  done
}

check_same_tables() {
  local f="$1" model="${template}/${1##*/}"
  [[ ! -f "${model}" ]] || report "${f}" < <(check_tables "${f}" "${model}" "$2")
}

folders=()
if (($# > 0)); then
  for name in "$@"; do
    name="${name%/}"
    folders+=("${research}/${name##*/}")
  done
else
  [[ -d "${template}" ]] || fail "${template}: missing"
  for dir in "${research}"/*/; do
    name="$(basename "${dir}")"
    [[ ! -d "${dir}" || "${legacy}" == *" ${name} "* ]] || folders+=("${research}/${name}")
  done
fi

for dir in "${folders[@]}"; do
  if [[ -d "${dir}" ]]; then
    check_folder "${dir}"
  else
    fail "${dir}: no such folder"
  fi
done

if ((failures > 0)); then
  echo "researchlint: ${failures} failure(s)"
  exit 1
fi
