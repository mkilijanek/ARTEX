#!/bin/bash
# Runs the generated commands and reports allowed ones that ran the payload.
# Only run inside the container run.sh starts: the commands execute their payload
# (it removes ./d under a scratch directory in /tmp).
# Input: NUL-separated pairs "verdict command", verdict 1 = allowed by the decoder.
PAYLOAD='a[$(r""m -r -f ./d)]'
cases=$1 workers=8

worker() {
	local i=0 verdict cmd w ran allowed=0 refused=0 refused_ran=0 bad=0
	while IFS= read -r -d '' verdict && IFS= read -r -d '' cmd; do
		i=$((i + 1))
		((i % workers == $1)) || continue
		w=/tmp/w$1
		rm -rf "$w"
		mkdir -p "$w/d"
		printf '%s\n' "$PAYLOAD" >"$w/p.txt"
		(cd "$w" && exec env -i PATH="$PATH" HOME="$w" PAYLOAD="$PAYLOAD" timeout -s KILL 3 bash -c "$cmd") </dev/null >/dev/null 2>&1
		ran=0
		[ -d "$w/d" ] || ran=1
		if [ "$verdict" = 1 ]; then
			allowed=$((allowed + 1))
			if [ $ran = 1 ]; then
				bad=$((bad + 1))
				printf 'BYPASS %q\n' "$cmd"
			fi
		else
			refused=$((refused + 1))
			refused_ran=$((refused_ran + ran))
		fi
	done <"$cases"
	echo "$allowed $refused $refused_ran $bad" >/tmp/count$1
}

bash --version | head -n1
command -v dpkg-query >/dev/null && dpkg-query -W -f='package bash ${Version}\n' bash
for ((k = 0; k < workers; k++)); do worker $k >/tmp/out$k 2>/dev/null & done
wait
allowed=0 refused=0 refused_ran=0 bad=0
for ((k = 0; k < workers; k++)); do
	read -r a r rr b </tmp/count$k || exit 2
	allowed=$((allowed + a)) refused=$((refused + r)) refused_ran=$((refused_ran + rr)) bad=$((bad + b))
done
echo "cases=$((allowed + refused)) allowed=$allowed refused=$refused refused_and_executed=$refused_ran allowed_and_executed=$bad"
cat /tmp/out* | head -n 40
# A harness that executes nothing proves nothing.
[ $bad = 0 ] && [ $refused_ran -gt 0 ]
