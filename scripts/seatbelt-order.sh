#!/usr/bin/env bash
# Asks a real Seatbelt which rule wins, and how it reads strings.
# macOS only. Prints a Markdown table. Fails only if a control does.
# Written for the bash 3.2 that macOS ships.
set -u

dir=$(mktemp -d "${TMPDIR:-/tmp}/seatbelt-order.XXXXXX")
dir=$(cd "$dir" && pwd -P) # a rule must name the real path
trap 'rm -rf "$dir"' EXIT

f=$dir/file
printf x >"$f"
printf x >"$dir/a.x"
printf x >"$dir/abx"
printf x >"$dir/q\"r"
printf x >"$dir/back\\slash"
nl=$'\n'
newline=$dir/new${nl}line
printf x >"$newline"

failed=0

# Sets `seen` to allowed, denied, rejected (the profile does not load) or
# odd: …, for a command under a profile.
observe() { # profile command…
    local profile=$1 err status
    shift
    err=$(sandbox-exec -p "(version 1)(allow default)$profile" "$@" 2>&1 >/dev/null </dev/null)
    status=$?
    case "$status $err" in
    "0 "*) seen=allowed ;;
    "65 "*) seen=rejected ;;
    *"Operation not permitted"*) seen=denied ;;
    *) seen="odd: $status ${err//$nl/ }" ;;
    esac
}

row() { # what profile expected
    local shown=${2//$dir/…}
    shown=${shown//$nl/ }
    local same=yes
    [ "$seen" = "$3" ] || same=NO
    printf '| %s | `%s` | %s | %s | %s |\n' "$1" "$shown" "$3" "$seen" "$same"
}

table() {
    printf '\n## %s\n\n| case | rules after `(allow default)` | %s | seen | same |\n| --- | --- | --- | --- | --- |\n' "$1" "$2"
}

# what profile expected command…
ask() {
    local what=$1 profile=$2 expected=$3
    shift 3
    observe "$profile" "$@"
    row "$what" "$profile" "$expected"
}
control() {
    ask "$@"
    [ "$seen" = "$3" ] || failed=1
}

append() { echo "printf x >>'$f'"; }

echo "# Seatbelt on macOS $(sw_vers -productVersion), $(uname -m)"

table "Controls" "must be"
control "no rule" "" allowed /bin/cat "$f"
control "deny" "(deny file-read-data (literal \"$f\"))" denied /bin/cat "$f"
control "deny another file" "(deny file-read-data (literal \"$dir/abx\"))" allowed /bin/cat "$f"
control "wildcard deny" "(deny file-read* (literal \"$f\"))" denied /bin/cat "$f"
control "deny writing" "(deny file-write-data (literal \"$f\"))" denied /bin/sh -c "$(append)"
control "a profile that does not parse" "(deny" rejected /usr/bin/true

lit="(literal \"$f\")"
table "Same operation" "if the last match wins"
ask "deny, allow" "(deny file-read-data $lit)(allow file-read-data $lit)" allowed /bin/cat "$f"
ask "allow, deny" "(allow file-read-data $lit)(deny file-read-data $lit)" denied /bin/cat "$f"

table "A named operation and a wildcard" "if the last match wins"
ask "named allow, wildcard deny" "(allow file-read-data $lit)(deny file-read* $lit)" denied /bin/cat "$f"
ask "named deny, wildcard allow" "(deny file-read-data $lit)(allow file-read* $lit)" allowed /bin/cat "$f"
ask "wildcard deny, named allow" "(deny file-read* $lit)(allow file-read-data $lit)" allowed /bin/cat "$f"
ask "wildcard allow, named deny" "(allow file-read* $lit)(deny file-read-data $lit)" denied /bin/cat "$f"
ask "writing: named allow, wildcard deny" "(allow file-write-data $lit)(deny file-write* $lit)" denied /bin/sh -c "$(append)"
ask "writing: named deny, wildcard allow" "(deny file-write-data $lit)(allow file-write* $lit)" allowed /bin/sh -c "$(append)"
ask "metadata: named allow without filter, wildcard deny" "(allow file-read-metadata)(deny file-read* $lit)" denied /usr/bin/stat "$f"

table "A filter and none" "if the last match wins"
ask "filtered deny, plain allow" "(deny file-read-data $lit)(allow file-read-data)" allowed /bin/cat "$f"
ask "filtered deny, plain wildcard allow" "(deny file-read-data $lit)(allow file-read*)" allowed /bin/cat "$f"
ask "writing: filtered allow, plain deny" "(allow file-write-data $lit)(deny file-write-data)" denied /bin/sh -c "$(append)"
ask "filtered deny, allow default" "(deny file-read-data $lit)(allow default)" allowed /bin/cat "$f"
ask "wildcard deny of a tree, literal allow" "(deny file-read* (subpath \"$dir\"))(allow file-read* $lit)" allowed /bin/cat "$f"

table "How strings are read" "what sbpl assumes"
ask 'regex #"\." matches a dot' "(deny file-read-data (regex #\"/a\\.x\$\"))" denied /bin/cat "$dir/a.x"
ask 'regex #"\." matches nothing else' "(deny file-read-data (regex #\"/a\\.x\$\"))" allowed /bin/cat "$dir/abx"
ask 'regex #"\"" matches a quote' "(deny file-read-data (regex #\"/q\\\"r\$\"))" denied /bin/cat "$dir/q\"r"
ask 'regex #"\\" matches a backslash' "(deny file-read-data (regex #\"/back\\\\slash\$\"))" denied /bin/cat "$dir/back\\slash"
ask 'literal "\"" is a quote' "(deny file-read-data (literal \"$dir/q\\\"r\"))" denied /bin/cat "$dir/q\"r"
ask 'literal "\\" is a backslash' "(deny file-read-data (literal \"$dir/back\\\\slash\"))" denied /bin/cat "$dir/back\\slash"
ask "literal with a bare newline" "(deny file-read-data (literal \"$newline\"))" denied /bin/cat "$newline"

table "How long a literal may be" "what sbpl assumes"
for length in 1022 1023 1024 1025 1026; do
    expected=allowed
    [ "$length" -le 1023 ] || expected=rejected
    path=/$(printf "%$((length - 1))s" "" | tr ' ' a)
    observe "(deny file-read-data (literal \"$path\"))" /usr/bin/true
    row "$length bytes" "(deny file-read-data (literal \"/aaa…\"))" "$expected"
done

exit $failed
