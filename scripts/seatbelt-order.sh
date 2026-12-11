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
base='(version 1)(allow default)'

# Sets `seen` to allowed, denied, rejected (the profile does not load) or
# odd: …, for a command under a profile.
observe() { # profile command…
    local profile=$1 err status
    shift
    err=$(sandbox-exec -p "$base$profile" "$@" 2>&1 >/dev/null </dev/null)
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
    shown=${shown//|/\\|}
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
ask 'regex #"\"" is no quote' "(deny file-read-data (regex #\"/q\\\"r\$\"))" rejected /bin/cat "$dir/q\"r"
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

# The model: each operation has its own rules, and a request they do not decide
# goes to the next wider one (file-read-data, file-read*, file*, default).
# Within one operation the filtered rules come first, then the others; in each
# group the last match wins.
write() { # what profile expected
    ask "$@" /bin/sh -c "$(append)"
}
read_() { ask "$@" /bin/cat "$f"; }
other="(literal \"$dir/abx\")"

table "Model: three levels, all filtered" "what the model says"
read_ "file* deny, file-read* allow" "(deny file* $lit)(allow file-read* $lit)" allowed
read_ "file-read* allow, file* deny" "(allow file-read* $lit)(deny file* $lit)" allowed
read_ "file-read* deny, file* allow" "(deny file-read* $lit)(allow file* $lit)" denied
read_ "file-read-data deny, file* allow" "(deny file-read-data $lit)(allow file* $lit)" denied
read_ "file-read-data allow, file* deny" "(allow file-read-data $lit)(deny file* $lit)" allowed
read_ "all three: data deny, read* allow, file* deny" "(deny file-read-data $lit)(allow file-read* $lit)(deny file* $lit)" denied
read_ "all three: data allow, read* deny, file* allow" "(allow file-read-data $lit)(deny file-read* $lit)(allow file* $lit)" allowed

table "Model: what does not match is left to the wider operation" "what the model says"
read_ "data allows another file, read* denies" "(allow file-read-data $other)(deny file-read* $lit)" denied
read_ "the same, other order" "(deny file-read* $lit)(allow file-read-data $other)" denied
read_ "data denies another file, read* denies" "(deny file-read-data $other)(deny file-read* $lit)" denied
write "data allows another file, write* denied without filter" "(deny file-write*)(allow file-write-data $other)" denied
write "the same, other order" "(allow file-write-data $other)(deny file-write*)" denied

table "Model: filters on one of two operations" "what the model says"
write "write* deny filtered, data allow" "(deny file-write* $lit)(allow file-write-data)" allowed
write "data allow, write* deny filtered" "(allow file-write-data)(deny file-write* $lit)" allowed
write "write* allow filtered, data deny" "(allow file-write* $lit)(deny file-write-data)" denied
write "data deny, write* allow filtered" "(deny file-write-data)(allow file-write* $lit)" denied
write "data allow filtered, write* deny" "(allow file-write-data $lit)(deny file-write*)" allowed
write "file* deny filtered, write* allow" "(deny file* $lit)(allow file-write*)" allowed
write "write* allow, file* deny filtered" "(allow file-write*)(deny file* $lit)" allowed

table "Model: no filters" "what the model says"
write "data deny, data allow" "(deny file-write-data)(allow file-write-data)" allowed
write "data allow, data deny" "(allow file-write-data)(deny file-write-data)" denied
write "data deny, write* allow" "(deny file-write-data)(allow file-write*)" denied
write "write* allow, data deny" "(allow file-write*)(deny file-write-data)" denied
write "data allow, write* deny" "(allow file-write-data)(deny file-write*)" allowed
write "write* deny, data allow" "(deny file-write*)(allow file-write-data)" allowed
write "write* deny, file* allow" "(deny file-write*)(allow file*)" denied
write "write* deny, allow default" "(deny file-write*)(allow default)" denied
base='(version 1)'
write "default allow, deny" "(allow default)(deny default)" denied
write "default deny, allow" "(deny default)(allow default)" allowed
base='(version 1)(deny default)(allow process*)(allow file-read*)(allow file-map-executable)(allow mach*)(allow sysctl*)(allow signal)'
write "deny default, allow data filtered" "(allow file-write-data $lit)" allowed
write "the same, deny default again at the end" "(allow file-write-data $lit)(deny default)" allowed
write "deny default alone" "" denied
base='(version 1)(allow default)'

table "Model: several operations, several filters" "what the model says"
read_ "data and write-data deny, read* allow" "(deny file-read-data file-write-data $lit)(allow file-read* $lit)" denied
read_ "read* and data deny, data allow" "(deny file-read* file-read-data $lit)(allow file-read-data $lit)" allowed
read_ "data allow, read* and data deny" "(allow file-read-data $lit)(deny file-read* file-read-data $lit)" denied
read_ "deny of two files, allow of one" "(deny file-read-data $lit $other)(allow file-read-data $lit)" allowed
read_ "require-not deny, literal allow" "(deny file-read-data (require-all (subpath \"$dir\") (require-not $other)))(allow file-read-data $lit)" allowed
read_ "literal allow, subpath deny" "(allow file-read-data $lit)(deny file-read-data (subpath \"$dir\"))" denied

table "Quotes in patterns" "what sbpl assumes"
q="$dir/q\"r"
quoted() { ask "$1" "(deny file-read-data (regex $2))" "$3" /bin/cat "$q"; }
quoted 'plain string, \"' '"/q\"r$"' denied
quoted 'plain string matches nothing else' '"/z\"r$"' allowed
quoted 'a dot' '#"/q.r$"' denied
quoted 'hex' '#"/q\x22r$"' allowed
quoted 'a class' '#"/q[^a-z]r$"' denied
ask 'plain string, \\. is an escaped dot' '(deny file-read-data (regex "/a\\.x$"))' denied /bin/cat "$dir/a.x"
ask 'plain string, \\. is not any character' '(deny file-read-data (regex "/a\\.x$"))' allowed /bin/cat "$dir/abx"
ask 'plain string, \\\\ is a backslash' '(deny file-read-data (regex "/back\\\\slash$"))' denied /bin/cat "$dir/back\\slash"
# Not as a regex, so that only the reader can object.
read_ '#"a\"b" is #"a\" and an atom' "(define z #\"a\\\"b\")(deny file-read-data $lit)" denied
read_ '\" ends a #"…" string' "(define z #\"a\\\")(deny file-read-data $lit)" denied

table "Escaped characters in patterns" "what sbpl assumes"
for c in '.' '*' '+' '?' '^' '$' '(' ')' '[' ']' '{' '}' '|' '\'; do
    name="$dir/m${c}n"
    printf x >"$name"
    ask "\\$c matches it" "(deny file-read-data (regex #\"/m\\${c}n\$\"))" denied /bin/cat "$name"
done
printf x >"$dir/mn"
printf x >"$dir/mmn"
for c in '.' '*' '+' '?' '{' '|'; do
    ask "\\$c matches nothing else" "(deny file-read-data (regex #\"/m\\${c}n\$\"))" allowed /bin/cat "$dir/mn"
done

table "Escapes in plain strings" "what sbpl assumes"
tab=$'\t'
printf x >"$dir/t${tab}b"
printf x >"$dir/hexA"
ask '\n' "(deny file-read-data (literal \"$dir/new\\nline\"))" denied /bin/cat "$newline"
ask '\t' "(deny file-read-data (literal \"$dir/t\\tb\"))" denied /bin/cat "$dir/t${tab}b"
ask '\x41' "(deny file-read-data (literal \"$dir/hex\\x41\"))" denied /bin/cat "$dir/hexA"
ask '\x41;' "(deny file-read-data (literal \"$dir/hex\\x41;\"))" allowed /bin/cat "$dir/hexA"

table "What the limit counts" "what sbpl assumes"
as() { printf "%${1}s" "" | tr ' ' a; }
slashes=$(printf '%20s' "" | sed 's/ /\\\\/g') # 20 escaped backslashes, 40 bytes
for length in 982 983 984 1002 1003 1004; do # 1023 as written; 1023 as read
    expected=allowed
    [ "$length" -le 1002 ] || expected=rejected
    observe "(deny file-read-data (literal \"/$(as "$length")$slashes\"))" /usr/bin/true
    row "$((length + 41)) bytes as written, $((length + 21)) as read" "(literal \"/aaa…\\\\\\\\…\")" "$expected"
done
for length in 1022 1023 1024; do
    expected=allowed
    [ "$length" -le 1022 ] || expected=rejected
    observe "(deny file-read-data (regex #\"/$(as "$length")\"))" /usr/bin/true
    row "a pattern of $((length + 1)) bytes" "(regex #\"/aaa…\")" "$expected"
done

table "Control characters" "guess"
printf x >"$dir/plain"
re_nl() { ask "$1" "(deny file-read-data (regex $2))" "$3" /bin/cat "$newline"; }
re_nl 'pattern, plain string, \n' '"/new\nline$"' denied
re_nl 'pattern, \n' '#"/new\nline$"' denied
re_nl 'pattern, a bare newline' "#\"/new${nl}line\$\"" denied
re_nl 'a dot matches a newline' '#"/new.line$"' denied
cr=$'\r'
printf x >"$dir/c${cr}r"
ask '\r' "(deny file-read-data (literal \"$dir/c\\rr\"))" denied /bin/cat "$dir/c${cr}r"
esc=$'\033'
printf x >"$dir/e${esc}e"
ask '\x1b' "(deny file-read-data (literal \"$dir/e\\x1be\"))" denied /bin/cat "$dir/e${esc}e"
# More C0 and DEL, as hex escapes.
for code in 01 7f; do
    c=$(printf "\\$(printf %o "0x$code")")
    printf x >"$dir/h${c}h"
    ask "\\x$code" "(deny file-read-data (literal \"$dir/h\\x${code}h\"))" denied /bin/cat "$dir/h${c}h"
done
# C1 characters, as UTF-8: raw in the string, or as two hex escapes.
for c1 in '\302\205' '\302\230'; do
    c=$(printf "$c1")
    printf x >"$dir/u${c}u"
    ask "C1 $c1, raw" "(deny file-read-data (literal \"$dir/u${c}u\"))" denied /bin/cat "$dir/u${c}u"
done
c=$(printf '\302\205')
ask 'C1 \302\205, as \xc2\x85' "(deny file-read-data (literal \"$dir/u\\xc2\\x85u\"))" denied /bin/cat "$dir/u${c}u"
# A control: another file, so a rule that matched everything would show.
printf x >"$dir/uXu"
ask 'C1 \302\205, raw, on another file' "(deny file-read-data (literal \"$dir/u${c}u\"))" allowed /bin/cat "$dir/uXu"

# Two volumes: one that ignores case, like most, and one that does not.
case_table() { # where directory
    local d=$2
    table "Case: $1" "if case is ignored"
    mkdir -p "$d/dir"
    printf x >"$d/dir/name"
    printf x >"$d/dir/é"
    printf x >"$d/dir/straße"
    c() { # what rule path
        ask "$1" "(deny file-read-data $2)" denied /bin/cat "$3"
    }
    c "literal, rule in capitals" "(literal \"$d/dir/NAME\")" "$d/dir/name"
    c "subpath, rule in capitals" "(subpath \"$d/DIR\")" "$d/dir/name"
    c "regex, rule in capitals" "(regex #\"/DIR/NAME\$\")" "$d/dir/name"
    c "regex, a class" "(regex #\"/dir/[N]ame\$\")" "$d/dir/name"
    c "regex, a range" "(regex #\"/dir/[M-O]ame\$\")" "$d/dir/name"
    c "prefix, rule in capitals" "(prefix \"$d/DIR/NA\")" "$d/dir/name"
    c "literal, accent in capitals" "(literal \"$d/dir/É\")" "$d/dir/é"
    c "regex, accent in capitals" "(regex #\"/dir/É\$\")" "$d/dir/é"
    c "literal, decomposed accent" "(literal \"$d/dir/"$'e\xcc\x81'"\")" "$d/dir/é"
    c "literal, ss for a sharp s" "(literal \"$d/dir/strasse\")" "$d/dir/straße"
    # The path asked for, not the rule, in capitals.
    if [ -e "$d/dir/NAME" ]; then
        c "literal, request in capitals" "(literal \"$d/dir/name\")" "$d/dir/NAME"
        c "regex, request in capitals" "(regex #\"/dir/name\$\")" "$d/dir/NAME"
    else
        printf x >"$d/dir/NAME"
        c "literal, another file in capitals" "(literal \"$d/dir/name\")" "$d/dir/NAME"
        c "subpath, another directory in capitals" "(subpath \"$d/dir\")" "$(mkdir "$d/DIR" && printf x >"$d/DIR/f" && echo "$d/DIR/f")"
        c "regex, another file in capitals" "(regex #\"/dir/name\$\")" "$d/dir/NAME"
        ask "an allow reaches another file in capitals" \
            "(deny file-read-data (subpath \"$d\"))(allow file-read-data (literal \"$d/dir/name\"))" allowed /bin/cat "$d/dir/NAME"
    fi
}
case_table "the usual volume" "$dir/usual"
if hdiutil create -quiet -size 20m -fs "Case-sensitive APFS" -volname sbplcase "$dir/case.dmg" &&
    hdiutil attach -quiet -nobrowse -mountpoint "$dir/mnt" "$dir/case.dmg"; then
    case_table "a volume where case counts" "$dir/mnt"
    hdiutil detach -quiet "$dir/mnt" -force || true
else
    echo "No case-sensitive volume could be made."
fi

table "Case: names that are not paths" "if case counts"
sysctl_() { ask "$1" "$2" "$3" /usr/sbin/sysctl -n kern.ostype; }
sysctl_ "sysctl-name" '(deny sysctl-read (sysctl-name "kern.ostype"))' denied
sysctl_ "sysctl-name in capitals" '(deny sysctl-read (sysctl-name "KERN.OSTYPE"))' allowed
sysctl_ "sysctl-name-prefix in capitals" '(deny sysctl-read (sysctl-name-prefix "KERN.OST"))' allowed

exit $failed
