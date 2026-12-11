#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# End-to-end test of p15d (root): real BPF programs, real WAL, checked by p15w-inspect and
# by the Python reader.
#   daemon/tests/it_p15d.sh BUILD_DIR          (make it-p15d)
# Cases: a timed run with a workload; a stop by SIGTERM; a forced spine overflow (ADR-0017
# confirmation: INVALID and a GAP record); network intent; code provenance (ADR-0025, with
# daemon/tests/it_provenance.py); no map syscall after attach (ADR-0026, strace); a bad flag (exit 64). Exit 0 only if all pass.
# Every run's process snapshots are checked too (ADR-0007 rule 3, ADR-0023 confirmations 2-3).
set -u
B=${1:-build}
T=$(mktemp -d /tmp/p15d-it-XXXXXX)
fail=0
PY=${P15_PYTHON:-python3}   # sudo resets PATH: CI passes its Python 3.14 here
ok()  { echo "  ok   $1"; }
bad() { echo "  FAIL $1"; fail=$((fail + 1)); }
check() { if eval "$1"; then ok "$2"; else bad "$2"; fi; }
# Every run is read by both readers: the C p15w-inspect and the Python one (python/p15/wal.py).
# Their record counts must agree line for line (ADR-0007: one format, readers kept in step).
counts() { sed -n '/^records:/,/^[^ r]/p' | grep -E '^(records:|  [A-Z_]+ +[0-9]+$)'; }
inspect() {
    local d rc pc; d=$(ls -d "$RUN"/*/ | head -1)
    "$B/p15w-inspect" "$@" "$d"; rc=$?
    if ! pc=$(PYTHONPATH=python "$PY" -m p15.wal "$d" 2>&1); then
        echo "python reader: $pc" >&2; bad "the Python reader accepts $RUN" >&2
    elif [ "$(printf '%s\n' "$pc" | counts)" != "$("$B/p15w-inspect" "$d" | counts)" ]; then
        bad "the Python reader's counts equal p15w-inspect's ($RUN)" >&2
    else
        ok "the Python reader's counts equal p15w-inspect's ($(basename "$RUN"))" >&2
    fi
    return $rc
}

# Network capture (ADR-0004) needs fentry/fexit, which some hosts refuse (the cloud dev
# container: E-0078). P15_IT_NET=1 (CI, the VM) makes that a failure instead of a skip.
# File identity (ADR-0015) needs fentry and kprobe.session as well, so it follows the same switch.
if "$B/net_probe" >/dev/null 2>&1; then NET=""; NET_OK=1; else NET="--no-net --no-files"; NET_OK=0; fi
if [ "$NET_OK" = 0 ] && [ "${P15_IT_NET:-auto}" = 1 ]; then
    echo "  FAIL network programs can't be loaded here, and P15_IT_NET=1 requires them"; exit 1
fi
echo "network capture and file identity: $([ $NET_OK = 1 ] && echo on || echo 'off (--no-net --no-files: fentry/fexit not loadable here)')"
storm() { local ps=(); for _ in $(seq "$1"); do /bin/true & ps+=($!); done; wait "${ps[@]}"; }   # not a bare wait: p15d is a job too
# p15d prints code=start once its hooks are attached and both self-tests passed: wait for that,
# not for a fixed time, so a slow start never hides events from the test (E-0089 follow-up)
# stopwait PID: stop p15d once the case's workload is done, and take its exit code. The cases below
# that run a workload beside p15d used a fixed --duration, which on the VM a workload could outlive:
# its sleeps can wake up to a second late (E-0317), so the last steps fell after p15d had stopped
# (case 28: "0 of the last 100"; case 30: the victim's last files, E-0318). They now run with a
# safety cap and are stopped here, after the workload, whatever its pace.
stopwait() { kill -INT "$1" 2>/dev/null; wait "$1"; }
started() { for _ in $(seq 150); do grep -q code=start "$1" 2>/dev/null && return 0; sleep 0.1; done; echo "  FAIL p15d did not start within 15 s: $(cat "$1")"; return 1; }
# the run's EXEC records of /bin/true, and the kernel's skips from the last STATS (ADR-0020)
true_execs() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
run = wal.read_run(Path(sys.argv[1]))
print(sum(1 for r in run.ring_records(0) if r.name == 'EXEC' and r.var['filename'] == b'/bin/true'))" "$1"; }
skips() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
st = [r for r in wal.read_run(Path(sys.argv[1])).ring_records(2) if r.name == 'STATS'][-1]
print(' '.join(f'{t}={st.f[t + \"_missed\"]}' for t in ('fork', 'exec', 'exit', 'rename')))" "$1"; }
# the snapshots and the ADR-0023 reconciliation, as p15-trace computes them:
#   <verdict> <forks unexplained> <exits unexplained> <fork losses> <exit losses> <kind:procs:complete>...
recon() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import trace
c = trace.load(Path(sys.argv[1])); r = c.recon
print(r.verdict.replace(' ', '_'), len(r.fork_unexplained), len(r.exit_unexplained), r.fork_losses, r.exit_losses,
      ' '.join(f'{s.kind}:{len(s.procs)}:{int(s.complete)}' for s in c.snapshots))" "$1"; }
# pid 1 must be in the opening snapshot. The cloud dev container's kernel never shows pid 1 to a
# task iterator, even one asked for tid 1 alone (E-0105): there, P15_IT_PID1=0 turns this check off.
pid1() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import trace
c = trace.load(Path(sys.argv[1])); print(int(any(k[0] == 1 for k in c.snapshots[0].procs)))" "$1"; }

echo "case 1: an 8 s run with 200 short processes, started once p15d is ready [t+${SECONDS}s]"
"$B/p15d" $NET --wal-dir "$T/c1" --duration 8 --stats-ms 200 --textfile "$T/c1.prom" 2>"$T/c1.err" &
pid=$!
started "$T/c1.err" && storm 200
wait $pid; rc=$?
RUN=$T/c1; inspect >"$T/c1.txt"; irc=$?
cat "$T/c1.err"; sed -n '1,4p;/^records/,$p' "$T/c1.txt"
check "[ $rc -eq 0 ]" "exit 0 (valid run)"
check "[ $irc -eq 0 ]" "p15w-inspect: every segment valid, every record passes, END present"
check "grep -q 'END: exit 0, state 0, invariant 1, signal 0' $T/c1.txt" "END: exit 0, RUNNING, invariant closed"
d1=$(ls -d "$T"/c1/*/ | head -1); n_exec=$(true_execs "$d1"); sk=$(skips "$d1"); n_stats=$(awk '$1=="STATS"{print $2}' "$T/c1.txt")
check "[ \"\${n_exec:-0}\" -ge 200 ]" "every one of the 200 children's EXEC of /bin/true is in the WAL (got ${n_exec:-0})"
check "[ \"$sk\" = 'fork=0 exec=0 exit=0 rename=0' ]" "the kernel skipped no spine event (ADR-0020: $sk)"
check "[ \"\${n_stats:-0}\" -ge 10 ]" "a STATS record every 200 ms (got ${n_stats:-0})"
check "grep -q '^p15_run_state 0' $T/c1.prom && grep -q 'type=\"exec\",cause=\"drained\"' $T/c1.prom" "Prometheus textfile written"
check "grep -q 'hooks.manifest = tp_btf/sched_process_fork' $T/c1.txt" "hook manifest in the header"
rc1=$(recon "$d1"); echo "  reconciliation: $rc1"
check "grep -q 'END: .*closing snapshot 1' $T/c1.txt" "END v2: the closing snapshot was taken (ADR-0023 rule 1)"
check "echo '$rc1' | grep -qE ' opening:[0-9]+:1 closing:[0-9]+:1$'" "an opening and a closing snapshot, both complete (their books close)"
check "echo '$rc1' | grep -q '^complete 0 0 '" "ADR-0023 confirmation 2: fork_unexplained = exit_unexplained = 0, verdict complete"
check "grep -qE 'PROC .* tgid=$pid .*path=\"[^\"]*/p15d\"' <(\"$B/p15w-inspect\" -v \"$d1\")" "the snapshot lists p15d itself, with its resolved path"
if [ "${P15_IT_PID1:-1}" = 1 ]; then
    check "[ \"$(pid1 "$d1")\" = 1 ]" "pid 1 is in the opening snapshot"
fi

echo "case 2: stop by SIGTERM [t+${SECONDS}s]"
"$B/p15d" $NET --wal-dir "$T/c2" 2>"$T/c2.err" &
pid=$!
started "$T/c2.err" && storm 20; kill -TERM $pid; wait $pid; rc=$?
RUN=$T/c2; inspect >"$T/c2.txt"; irc=$?
grep '^END' "$T/c2.txt"
check "[ $rc -eq 0 ] && [ $irc -eq 0 ]" "exit 0, WAL valid"
check "grep -q 'END: exit 0, state 0, invariant 1, signal 15' $T/c2.txt" "END records signal 15"
check "grep -q 'END: .*closing snapshot 1' $T/c2.txt" "a stop by signal is orderly: the closing snapshot was taken"

echo "case 3: forced spine overflow (4 KiB ring, drain paused 300 ms per poll, 400 processes) [t+${SECONDS}s]"
"$B/p15d" $NET --wal-dir "$T/c3" --duration 5 --spine-ring-kb 4 --test-drain-pause-ms 300 --no-rt 2>"$T/c3.err" &
pid=$!
started "$T/c3.err" && storm 400
wait $pid; rc=$?
RUN=$T/c3; inspect >"$T/c3.txt"; irc=$?
cat "$T/c3.err"; sed -n '/^records/,$p' "$T/c3.txt"
n_gap=$(awk '$1=="GAP"{print $2}' "$T/c3.txt")
check "[ $rc -eq 4 ]" "exit 4 (INVALID)"
check "[ $irc -eq 0 ]" "the WAL itself is still valid"
check "[ \"\${n_gap:-0}\" -ge 1 ]" "GAP records locate the loss (got ${n_gap:-0})"
check "grep -q 'END: exit 4, state 2, invariant 1' $T/c3.txt" "END: INVALID, and the books still close (loss is counted)"
rc3=$(recon "$(ls -d "$T"/c3/*/ | head -1)"); echo "  reconciliation: $rc3"
read -r v3 fu3 eu3 fl3 el3 _ <<<"$rc3"
check "[ \"$v3\" = complete ] || [ \"$v3\" = repaired ]" "ADR-0023 confirmation 3: the reconciliation is not INVALID under forced loss ($v3)"
check "[ \"$fu3\" -le \"$fl3\" ] && [ \"$eu3\" -le \"$el3\" ]" "unexplained forks $fu3 <= counted $fl3, exits $eu3 <= counted $el3"

if [ "$NET_OK" = 1 ]; then
echo "case 5: network intent (ADR-0004): a TCP server on a port, two clients, a refused connect [t+${SECONDS}s]"
PORT=18077
"$B/p15d" --wal-dir "$T/c5" --duration 6 --stats-ms 500 2>"$T/c5.err" &
pid=$!
started "$T/c5.err"
python3 -c "
import socket, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', $PORT)); s.listen(8)
for _ in range(2):
    c, _ = s.accept(); c.close()
time.sleep(0.2)
" &
srv=$!
sleep 0.5
for _ in 1 2; do python3 -c "import socket; socket.create_connection(('127.0.0.1', $PORT)).close()"; done
python3 -c "
import socket
s = socket.socket()          # blocking: the refusal comes back from connect itself
try: s.connect(('127.0.0.1', $((PORT + 1))))
except OSError: pass
"
wait $srv; wait $pid; rc=$?
RUN=$T/c5; inspect -v >"$T/c5.txt"; irc=$?
grep -E "NET .*:$PORT|NET .*:$((PORT + 1))" "$T/c5.txt" | sed 's/^ *//' | head -12
sed -n '/^records/,$p' "$T/c5.txt"
lc=$(grep -E "NET .*op=LISTEN .*local=127.0.0.1:$PORT " "$T/c5.txt" | sed -n 's/.*cookie=\([0-9]*\).*/\1/p' | head -1)
check "[ $rc -eq 0 ] && [ $irc -eq 0 ]" "exit 0, WAL valid"
check "[ -n \"$lc\" ]" "the server's LISTEN on port $PORT, with its socket cookie ($lc)"
check "[ \$(grep -cE \"op=ACCEPT .*local=127.0.0.1:$PORT .*peer=$lc \" $T/c5.txt) -eq 2 ]" "two ACCEPTs whose peer cookie is the listener's"
check "[ \$(grep -cE \"op=CONNECT proto=tcp ret=0 .*remote=127.0.0.1:$PORT \" $T/c5.txt) -eq 2 ]" "two CONNECTs to port $PORT, ret 0"
check "grep -qE \"op=CONNECT proto=tcp ret=-111 .*remote=127.0.0.1:$((PORT + 1)) \" $T/c5.txt" "the refused connect, ret -111 (ECONNREFUSED)"
check "grep -q 'NET_STATS' $T/c5.txt" "NET_STATS records written"
# the demo query (STATE 19.4) on the same real run: p15-trace, text and HTML
d5=$(ls -d "$T"/c5/*/ | head -1)
PYTHONPATH=python "$PY" -m p15.trace --port $PORT "$d5" --html "$T/c5-$PORT.html" >"$T/c5-trace.txt" 2>&1; trc=$?
PYTHONPATH=python "$PY" -m p15.trace --port $((PORT + 1)) "$d5" >"$T/c5-trace-refused.txt" 2>&1; trc2=$?
sed -n '/^Summary/,/^Processes/p' "$T/c5-trace.txt" | head -14
check "[ $trc -eq 0 ] && [ $trc2 -eq 0 ] && head -c 15 $T/c5-$PORT.html | grep -q '<!doctype html>'" "p15-trace: text and HTML reports made"
check "grep -q 'Summary: 1 listener(s); 2 connection(s) accepted, 2 of them from a process on this host; 2 connect(s) to the port, 0 refused' $T/c5-trace.txt" "p15-trace: 1 listener, 2 accepts, both clients found on this host"
check "grep -qE '^  127.0.0.1:$PORT tcp  cookie $lc  listening from .* by python3 \\($srv\\)' $T/c5-trace.txt" "p15-trace: the listener is the server process ($srv), cookie $lc"
check "[ \$(grep -cE 'client: python3 \\([0-9]+\\) ← ' $T/c5-trace.txt) -eq 2 ]" "p15-trace: each accept joined to its client process and that process's parent"
check "[ \$(grep -cE 'client: python3 \\([0-9]+\\) ← .*\\(exact, by TCP sequence number' $T/c5-trace.txt) -eq 2 ]" "p15-trace: both clients joined exactly, by the TCP client sequence number (ADR-0022)"
check "grep -q 'client -> accept: 2 exact, by the TCP client sequence number' $T/c5-trace.txt && grep -q '0 same-endpoint connect(s) set aside' $T/c5-trace.txt && grep -q ' 0 TCP record(s) without a sequence number' $T/c5-trace.txt" "p15-trace: 2 exact joins, 0 set aside, every TCP record carries its ISN"
check "grep -qE 'ECONNREFUSED \\(-111\\) +by python3' $T/c5-trace-refused.txt" "p15-trace: the refused connect to port $((PORT + 1)), with its process"
if [ -n "${P15_IT_KEEP:-}" ]; then     # CI keeps the real run and its reports as an artifact
    mkdir -p "$P15_IT_KEEP" && cp -r "$d5" "$P15_IT_KEEP/" && cp "$T"/c5-trace*.txt "$T/c5-$PORT.html" "$T/c5.txt" "$P15_IT_KEEP/"
fi
else
echo "case 5: SKIP (network capture not loadable here; CI and the VM run it with P15_IT_NET=1) [t+${SECONDS}s]"
fi

echo "case 6: code provenance (ADR-0025): a program run from memory, three stream kinds, a pipe, PROC v2 against EXEC v2 [t+${SECONDS}s]"
"$B/p15d" $NET --wal-dir "$T/c6" --duration 6 --stats-ms 500 2>"$T/c6.err" &
pid=$!
started "$T/c6.err" && "$PY" daemon/tests/it_provenance.py workload "$T"
wait $pid; rc=$?
kill "$(cat "$T/c6-live.pid" 2>/dev/null)" 2>/dev/null
RUN=$T/c6; inspect >"$T/c6.txt"; irc=$?
check "[ $rc -eq 0 ] && [ $irc -eq 0 ]" "exit 0, WAL valid"
d6=$(ls -d "$T"/c6/*/ | head -1)
while IFS= read -r line; do
    case "$line" in ok\ *) ok "${line#ok }";; FAIL\ *) bad "${line#FAIL }";; *) bad "unexpected checker output: $line";; esac
done < <(PYTHONPATH=python "$PY" daemon/tests/it_provenance.py check "$d6" "$T" 2>&1)

echo "case 7: no map syscall once a program is attached (ADR-0026), traced with strace [t+${SECONDS}s]"
if command -v strace >/dev/null; then
    strace -f -v -e trace=bpf -o "$T/c7.strace" "$B/p15d" $NET --wal-dir "$T/c7" --duration 3 --stats-ms 200 2>"$T/c7.err"; rc=$?
    c7=$("$PY" -c "
import re, sys
lines = open(sys.argv[1]).read().splitlines()
first = next((i for i, l in enumerate(lines) if 'BPF_LINK_CREATE' in l and 'BPF_TRACE_ITER' not in l), None)
if first is None:
    print('no-attach'); sys.exit()
mapc = re.compile(r'BPF_MAP_(LOOKUP|UPDATE|DELETE|GET_NEXT)')
print(sum(bool(mapc.search(l)) for l in lines[first:]), sum('BPF_OBJ_GET_INFO_BY_FD' in l for l in lines[first:]))" "$T/c7.strace")
    check "[ $rc -eq 0 ]" "exit 0 under strace"
    check "[ \"\${c7%% *}\" = 0 ]" "after the first event attach: 0 map lookups, updates or deletes (got: ${c7%% *})"
    check "[ \"\${c7##* }\" -gt 0 ] 2>/dev/null" "  ... while p15d did read the kernel's skip counters by info call (${c7##* } calls): the trace saw the run"
else
    bad "strace is not installed: case 7 cannot run (install strace)"
fi

echo "case 8: file identity (ADR-0015, step 2a part 2): a file created, reopened and read, a FIFO open that fails in ->open [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
# A file opened over and over while p15d starts: some open falls inside the load-time self-tests,
# whose reader throws its record away. The object's facts must still reach the WAL (the facts
# epoch, E-0151).
E8=$(mktemp /tmp/p15d-it8-early-XXXXXX); E8=$(realpath "$E8"); D8=/nonexistent
# the loop ends when the file goes, or after 20 s on its own, whatever happens to this script
( end=$(( $(date +%s) + 20 )); while [ -e "$E8" ] && [ ! -e "$E8.stop" ] && [ "$(date +%s)" -lt "$end" ]; do cat "$E8" >/dev/null 2>&1; done ) &
loop=$!
trap 'rm -f "$E8" "$E8.stop"' EXIT
# p15d pauses after its self-tests, before the WAL opens (a test switch): the loop stops there, and
# one last open of the file falls in that window. With the loop's opens during the self-tests taken
# by their reader, only the loader's facts epoch puts this file's facts in the WAL (E-0161).
"$B/p15d" --wal-dir "$T/c8" --duration 4 --stats-ms 200 --test-start-pause-ms 1500 2>"$T/c8.err" &
pid=$!
for _ in $(seq 150); do grep -q code=test_pause "$T/c8.err" 2>/dev/null && break; sleep 0.1; done
touch "$E8.stop"; wait $loop 2>/dev/null; cat "$E8" >/dev/null   # the last open of it, in the window
if started "$T/c8.err"; then
    rm -f "$E8" "$E8.stop"
    D8=$(mktemp -d /tmp/p15d-it8-XXXXXX); D8=$(realpath "$D8")
    printf 'it_p15d\n' > "$D8/f1"; cat "$D8/f1" >/dev/null; mkfifo "$D8/fifo"
    "$PY" -c "
import errno, os, sys
try: os.open(sys.argv[1], os.O_WRONLY | os.O_NONBLOCK)
except OSError as e: sys.exit(0 if e.errno == errno.ENXIO else 1)
sys.exit(1)" "$D8/fifo"; frc=$?
fi
wait $pid; rc=$?
RUN=$T/c8; inspect -v >"$T/c8.txt"; irc=$?
grep -E "OPEN .*path=\"$D8" "$T/c8.txt" | sed 's/^ *//' | head -4
f1fid=$(grep -E "OPEN .*path=\"$D8/f1\"" "$T/c8.txt" | sed -n 's/.* fid=\([0-9]*\) .*/\1/p' | head -1)
fifofid=$(grep -E "OPEN .*path=\"$D8/fifo\"" "$T/c8.txt" | sed -n 's/.* fid=\([0-9]*\) .*/\1/p' | head -1)
check "[ $rc -eq 0 ] && [ $irc -eq 0 ] && [ \"${frc:-1}\" -eq 0 ]" "exit 0, WAL valid, the FIFO open failed with ENXIO"
check "[ \$(grep -cE \"OPEN .*path=\\\"$D8/f1\\\"\" $T/c8.txt) -ge 2 ]" "an OPEN with its path for the create and the read of f1"
check "grep -qE \"OPEN .*path=\\\"$D8/f1\\\".* dev=[0-9]+:[0-9]+ ino=[0-9]+\" $T/c8.txt" "  ... the first one carries the object's facts"
check "grep -qE \"OPEN .*path=\\\"$E8\\\".* dev=[0-9]+:[0-9]+ ino=[0-9]+\" $T/c8.txt" "a file first opened while p15d was starting has its facts in the WAL (facts epoch)"
check "[ \$(grep -E \"OPEN .*path=\\\"$E8\\\"\" $T/c8.txt | sed 's/.* obj=\\([0-9]*\\) .*/\\1/' | sort -u | wc -l) -eq 1 ]" "  ... and every open of it names one object"
check "[ -n \"$f1fid\" ] && grep -qE \"CLOSE .* fid=$f1fid obj=[0-9]+ fflags=0x0 \" $T/c8.txt" "a CLOSE for f1's first open file (fid $f1fid), opened"
check "[ -n \"$fifofid\" ] && grep -qE \"CLOSE .* fid=$fifofid obj=[0-9]+ fflags=0x[26]0 \" $T/c8.txt" "the FIFO open ends with CLOSE NEVER_OPENED (fid $fifofid)"
check "grep -q 'FILE_STATS' $T/c8.txt && ! grep -qE 'FILE_STATS .* open_lost=[1-9]' $T/c8.txt" "FILE_STATS records written, no OPEN lost"
check "grep -q 'END: exit 0, state 0, invariant 1' $T/c8.txt" "END: exit 0, RUNNING, the books close with file identity in them"
rm -rf "$D8"; rm -f "$E8"; kill $loop 2>/dev/null
else
echo "case 8: SKIP (file identity not loadable here; CI and the VM run it with P15_IT_NET=1) [t+${SECONDS}s]"
fi

echo "case 9: files already open at start (ADR-0015 rule 7, the snapshot's FD pass) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
D9=$(mktemp -d /tmp/p15d-it9-XXXXXX); D9=$(realpath "$D9")
printf 'held\n' > "$D9/held"; printf 'again\n' > "$D9/again"
# opened before p15d starts, held on fd 3, stdin a pipe: only the FD pass can name them
# It lives until killed below: a fixed 6 s life ended before p15d's opening snapshot when p15d's
# start took longer on the VM (the holder gone, no FD row: E-0319).
( exec 3<"$D9/held"; exec sleep 300 ) < <(exec sleep 30) &   # fd 0 stays a pipe after its writer ends
holder=$!
sleep 0.3
# segments of 1 s: each opening snapshot repeats the FD pass and starts a new facts epoch, so a
# file opened in two segments has its facts in both (ADR-0007's self-describing segments, E-0160)
"$B/p15d" --wal-dir "$T/c9" --duration 120 --stats-ms 200 --rotate-s 1 2>"$T/c9.err" &
pid=$!
if started "$T/c9.err"; then
    sleep 0.3; cat "$D9/held" "$D9/again" >/dev/null; kill $holder 2>/dev/null; wait $holder 2>/dev/null
    sleep 2.2; cat "$D9/again" >/dev/null                         # at least one rotation later
fi
kill $holder 2>/dev/null; wait $holder 2>/dev/null
stopwait $pid; rc=$?
RUN=$T/c9; inspect -v >"$T/c9.txt"; irc=$?
row=$(grep -E "FD .* tgid=$holder .* snap=0 fd=3 " "$T/c9.txt" | head -1)
echo "$row" | sed 's/^ *//' | cut -c1-240
hfid=$(echo "$row" | sed -n 's/.* fid=\([0-9]*\) .*/\1/p'); hobj=$(echo "$row" | sed -n 's/.* obj=\([0-9]*\) .*/\1/p')
check "[ $rc -eq 0 ] && [ $irc -eq 0 ]" "exit 0, WAL valid"
held_ok=0; case "$row" in *"path=\"$D9/held\""*) held_ok=1;; esac
check "[ $held_ok = 1 ]" "an FD row for the holder's fd 3, with the file's path (fid $hfid, obj $hobj)"
check "[ \$(grep -cE \"FD .* tgid=$holder .* snap=0 fd=[012] \" $T/c9.txt) -eq 3 ]" "  ... and for its fds 0, 1 and 2 (the streams of a process older than capture)"
check "[ -n \"$hobj\" ] && grep -qE \"OPEN .* obj=$hobj .*path=\\\"$D9/held\\\"\" $T/c9.txt" "a later open of the same file names the FD row's object"
check "[ -n \"$hfid\" ] && grep -qE \"CLOSE .* fid=$hfid \" $T/c9.txt" "the holder's exit ends that open file: CLOSE fid $hfid"
check "grep -qE 'SNAP_DONE .* fd: error=0 .* write_failed=0 .* invalid=0 unwritten=0' $T/c9.txt" "SNAP_DONE carries the FD pass's books, nothing lost"
nseg=$(ls "$T"/c9/*/seg-*.p15w 2>/dev/null | wc -l)
check "[ $nseg -ge 2 ] && [ \$(grep -cE 'SNAP_DONE .*/opening .* fd: error=0' $T/c9.txt) -ge 2 ]" "every segment's opening snapshot has an FD pass ($nseg segments)"
check "[ \$(grep -cE \"OPEN .*path=\\\"$D9/again\\\".* dev=[0-9]+:[0-9]+ ino=\" $T/c9.txt) -eq 2 ]" "a file opened in two segments carries its facts in both (the facts epoch)"
check "grep -q 'END: exit 0, state 0, invariant 1' $T/c9.txt" "END: exit 0, RUNNING, the books close"
rm -rf "$D9"
else
echo "case 9: SKIP (file identity not loadable here; CI and the VM run it with P15_IT_NET=1)"
fi

echo "case 10: the stop's watchdog (E-0162): a writer that stands still, and one that is only slow [t+${SECONDS}s]"
t0=$(date +%s)
"$B/p15d" --wal-dir "$T/c10" $NET --duration 1 --stop-stall-s 2 --test-writer-stall-ms 30000 2>"$T/c10.err"; rc=$?
dt=$(( $(date +%s) - t0 ))
RUN=$T/c10; inspect >"$T/c10.txt" 2>&1
check "[ $rc -eq 75 ]" "a writer stuck in the closing snapshot: exit 75 (STUCK), got $rc"
check "[ $dt -lt 20 ]" "  ... within the watchdog's bound, not the writer's 30 s ($dt s)"
check "grep -q 'code=stuck .*the closing snapshot' $T/c10.err" "  ... the log names the phase"
check "grep -q 'valid to the end' $T/c10.txt && grep -q 'END: none' $T/c10.txt" "  ... the WAL is valid and has no END"
"$B/p15d" --wal-dir "$T/c10b" $NET --duration 1 --stop-stall-s 2 --test-writer-stall-ms 800 2>"$T/c10b.err"; rc=$?
RUN=$T/c10b; inspect >"$T/c10b.txt" 2>&1
check "[ $rc -eq 0 ] && grep -q 'END: exit 0' $T/c10b.txt" "a writer slow for 0.8 s, under the 2 s bound: an orderly stop, END written"

echo "case 11: a full queue loses nothing (E-0173): 4 batches of 16 KiB, a writer slowed to 100 ms a batch, 2000 processes, spine only [t+${SECONDS}s]"
# from the last STATS and FILE_STATS: queue_full, the spine's reserve failures, file records lost to the bulk ring
qstat() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
last = {r.name: r for r in wal.read_run(Path(sys.argv[1])).ring_records(2)}
st, fs = last['STATS'], last.get('FILE_STATS')
bulk = sum(v for k, v in fs.f.items() if k.endswith('_lost')) if fs else 0
print(st.f['queue_full'], sum(st.f[t + '_reserve_failed'] for t in ('fork', 'exec', 'exit', 'rename')), bulk)" "$1"; }
"$B/p15d" --wal-dir "$T/c11" --no-net --no-files --queue-batches 4 --batch-kb 16 --test-writer-batch-ms 100 --stop-stall-s 60 2>"$T/c11.err" &
pid=$!
started "$T/c11.err" && storm 2000
sleep 1; kill -TERM $pid; wait $pid; rc=$?
RUN=$T/c11; inspect >"$T/c11.txt" 2>&1
d11=$(ls -d "$T"/c11/*/ | head -1); n_exec=$(true_execs "$d11"); read -r qf rf _ <<<"$(qstat "$d11")"
echo "  queue_full $qf, spine reserve failures $rf; EXEC of /bin/true: ${n_exec:-0}; $(grep -o 'END: [^\"]*' "$T/c11.txt")"
check "[ \"\${qf:-0}\" -gt 0 ]" "the queue was full during the run (the path under test ran: queue_full ${qf:-none})"
check "[ \"\${rf:-1}\" = 0 ]" "the spine ring absorbed the backlog: no reserve failed"
check "[ $rc -eq 0 ] && grep -q 'END: exit 0, state 0, invariant 1' $T/c11.txt" "exit 0, RUNNING, the invariant closed: no record was taken and dropped (rc $rc)"
check "[ \"\${n_exec:-0}\" -ge 2000 ]" "every one of the 2000 children's EXEC is in the WAL (got ${n_exec:-0})"
if [ "$NET_OK" = 1 ]; then
    # the bulk ring's turn: every exec opens a few files, so 600 processes flood it with OPEN and CLOSE.
    # A bulk ring that fills is a counted loss (DEGRADED, exit 3) and allowed; a broken invariant is not.
    "$B/p15d" --wal-dir "$T/c11b" --queue-batches 4 --batch-kb 16 --test-writer-batch-ms 20 --stop-stall-s 60 2>"$T/c11b.err" &
    pid=$!
    started "$T/c11b.err" && storm 600
    sleep 1; kill -TERM $pid; wait $pid; rc=$?
    RUN=$T/c11b; inspect >"$T/c11b.txt" 2>&1
    d11=$(ls -d "$T"/c11b/*/ | head -1); read -r qf rf bl <<<"$(qstat "$d11")"
    echo "  with file identity and NET: queue_full $qf, spine reserve failures $rf, bulk records lost to the ring $bl; $(grep -o 'END: [^\"]*' "$T/c11b.txt")"
    check "[ \"\${qf:-0}\" -gt 0 ]" "  ... the queue was full during the run (queue_full ${qf:-none})"
    check "{ [ $rc -eq 0 ] || [ $rc -eq 3 ]; } && grep -qE 'END: exit [03], state [01], invariant 1' $T/c11b.txt" "  ... the invariant closed with the bulk ring flooded: every record written or counted (rc $rc)"
    check "[ $rc -eq 0 ] || [ \"\${bl:-0}\" -gt 0 ]" "  ... and a DEGRADED end only with a counted loss (lost $bl)"
else
    echo "  SKIP the bulk ring's flood (file identity not loadable here; CI and the VM run it)"
fi

echo "case 12: the path program left unattached: the session return writes every open, walked, with its object (E-0190, ADR-0029) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    "$B/p15d" --wal-dir "$T/c12" --test-no-path-fentry --duration 2 2>"$T/c12.err"; rc=$?
    RUN=$T/c12; inspect >"$T/c12.txt" 2>&1
    # a failed self-test ends p15d with its own exit code before start: rc 0 means its no-path checks passed
    check "[ $rc -eq 0 ] && grep -q 'END: exit 0, state 0, invariant 1' $T/c12.txt" "the self-test's no-path checks passed; exit 0, RUNNING, the invariant closed (rc $rc)"
    c12=$(PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
from p15 import records as R
run = wal.read_run(Path(sys.argv[1]))
bulk = list(run.ring_records(1))
opens = {r.f['fid']: r for r in bulk if r.name == 'OPEN'}
closes = [r for r in bulk if r.name == 'CLOSE' and r.f['fid'] in opens]
walked = [r for r in opens.values() if r.f['fflags'] & R.gen.FF_PATH_WALKED]
named = sum(1 for r in walked if r.var['path'] and (r.var['path'][:1] == b'/' or b':' in r.var['path']))
unnamed = [r for r in opens.values() if r.f['fflags'] & R.gen.FF_PATH_MISSING]
missing = len(unnamed)
by_fs = {}   # unnamed opens by filesystem magic (a d_dname the walk does not know): for the log
for r in unnamed:
    fm = r.var['facts']['fs_magic'] if r.var.get('facts') is not None else 0
    by_fs[fm] = by_fs.get(fm, 0) + 1
fs = [r for r in run.ring_records(2) if r.name == 'FILE_STATS']
print(len(opens), len(walked), missing, named, len(closes), sum(1 for r in closes if r.f['obj'] == opens[r.f['fid']].f['obj'] != 0),
      fs[-1].f['walked'] if fs else -1, ','.join(f'{k:#x}:{v}' for k, v in sorted(by_fs.items())) or '-')" "$(ls -d "$T"/c12/*/ | head -1)")
    read -r n_open n_walked n_missing n_named n_close n_same fs_walked fs_unnamed <<<"$c12"
    echo "  OPEN $n_open (PATH_WALKED $n_walked, $n_named with a path; PATH_MISSING $n_missing, by fs magic $fs_unnamed); CLOSE of those $n_close, naming the OPEN's object $n_same; last FILE_STATS walked $fs_walked"
    check "[ \"\${n_open:-0}\" -gt 0 ] && [ \"$n_open\" = \"\$((n_walked + n_missing))\" ]" "every OPEN came from the session return (PATH_WALKED or PATH_MISSING)"
    check "[ \"\${n_walked:-0}\" -gt 0 ] && [ \"$n_walked\" = \"$n_named\" ]" "every walked OPEN has a path, rooted or made as the filesystem names it"
    # the last FILE_STATS is written before the final drain, so it can trail the records; the books (END above) close exactly
    check "[ \"\${fs_walked:-0}\" -gt 0 ] && [ \"$fs_walked\" -le \"\${n_walked:-0}\" ]" "FILE_STATS counts walked opens, never more than the WAL holds"
    check "[ \"\${n_close:-0}\" -gt 0 ] && [ \"$n_close\" = \"$n_same\" ]" "every CLOSE of those opens names the OPEN's object, not 0"
else
    echo "  SKIP (file identity not loadable here; CI and the VM run it)"
fi

echo "case 13: --flow: a known workload's reads, writes, sends and receives become FLOW records (ADR-0005, step 2b) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    D13=$(mktemp -d /tmp/p15d-it13-XXXXXX); D13=$(realpath "$D13")
    "$B/p15d" --wal-dir "$T/c13" --flow --duration 120 --stats-ms 200 2>"$T/c13.err" &
    pid=$!
    if started "$T/c13.err"; then
        # one process, known sizes: a 12345-byte write and read of a file, a 7-byte writev and
        # readv, 3331 bytes through a pipe, and over a TCP loopback pair 321 bytes by write() (a vfs
        # call on a socket: the tracepoint's SEND alone), 222 by send(), received with MSG_WAITALL,
        # and one MSG_PEEK receive. It prints its pid for the checks.
        wl=$("$PY" - "$D13" <<'WL'
import os, socket, sys
d = sys.argv[1]
fd = os.open(d + "/w", os.O_CREAT | os.O_RDWR, 0o600)
assert os.write(fd, b"x" * 12345) == 12345
os.lseek(fd, 0, 0); assert len(os.read(fd, 12345)) == 12345
assert os.writev(fd, [b"abc", b"defg"]) == 7
os.lseek(fd, 12345, 0); assert os.readv(fd, [bytearray(3), bytearray(4)]) == 7
os.close(fd)
r, w = os.pipe(); assert os.write(w, b"p" * 3331) == 3331; assert len(os.read(r, 3331)) == 3331
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(1)
c = socket.create_connection(srv.getsockname()); s, _ = srv.accept()
assert os.write(c.fileno(), b"s" * 321) == 321
assert c.send(b"t" * 222) == 222
assert len(s.recv(10, socket.MSG_PEEK)) > 0
assert len(s.recv(543, socket.MSG_WAITALL)) == 543
print(os.getpid())
WL
)
    fi
    stopwait $pid; rc=$?
    RUN=$T/c13; inspect >"$T/c13.txt"; irc=$?
    c13=$(PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
from p15 import records as R
g = R.gen
run = wal.read_run(Path(sys.argv[1])); me = int(sys.argv[2] or 0)
bulk = list(run.ring_records(1))
fl = [r for r in bulk if r.name == 'FLOW' and r.h['tgid'] == me]
k = lambda kind, n, ff=0: sum(1 for r in fl if r.f['kind'] == kind and r.f['bytes'] == n and (r.f['fflags'] & ff) == ff)
files = [r for r in bulk if r.name == 'FILE' and r.h['tgid'] == me]
nets = {r.f['sock_cookie'] for r in bulk if r.name == 'NET' and r.h['tgid'] == me and r.f['op'] in (1, 2)}
joined = sum(1 for r in files if r.f['seen'] == 5 and r.f.get('sock_cookie', 0) in nets)
st = [r for r in run.ring_records(2) if r.name == 'FLOW_STATS'][-1].f
print(k(1, 12345), k(2, 12345), k(2, 7, g.FF_VECTORED), k(1, 7, g.FF_VECTORED), k(2, 3331), k(1, 3331),
      k(4, 321), k(4, 222), sum(r.f['bytes'] for r in fl if r.f['kind'] == 3 and not r.f['fflags'] & g.FF_PEEK),
      sum(1 for r in fl if r.f['kind'] == 3 and r.f['fflags'] & g.FF_PEEK), k(2, 321),
      sum(1 for r in files if r.f['seen'] == 3), sum(1 for r in files if r.f['seen'] == 5),
      sum(1 for r in fl if r.f['first_ts'] > r.f['last_ts']), sum(1 for r in fl if r.f['fflags'] & g.FF_START_UNKNOWN),
      st['v_owned_by_sock'], st['flow_invalid'], st['flow_lost'], st['file_lost'], st['flow_missed'], st['v_release_none'], joined, len(nets))" \
      "$(ls -d "$T"/c13/*/ | head -1)" "${wl:-0}")
    read -r rd12 wr12 wv7 rv7 pw99 pr99 snd321 snd222 rcvb peek wr321 f_io f_net rev unk own inv flost filost miss relnone joined nnet <<<"$c13"
    echo "  workload pid ${wl:-?}: READ/WRITE 12345 $rd12/$wr12, readv/writev 7 $rv7/$wv7, pipe 3331 $pr99/$pw99; SEND 321 $snd321, 222 $snd222; RECV bytes $rcvb, PEEK $peek; FILE seen io $f_io, net $f_net; vfs on a socket $own"
    check "[ $rc -eq 0 ] && [ $irc -eq 0 ] && grep -q 'END: exit 0, state 0, invariant 1' $T/c13.txt" "--flow: exit 0, WAL valid in both readers, RUNNING, books B1-B5 closed (rc $rc)"
    check "[ -n \"${wl:-}\" ] && [ \"$rd12\" = 1 ] && [ \"$wr12\" = 1 ]" "the 12345-byte write and read are one WRITE and one READ"
    check "[ \"$wv7\" = 1 ] && [ \"$rv7\" = 1 ]" "writev and readv are one WRITE and one READ each, flagged VECTORED"
    check "[ \"$pw99\" = 1 ] && [ \"$pr99\" = 1 ]" "the pipe's 3331 bytes are one WRITE and one READ"
    check "[ \"$snd321\" = 1 ] && [ \"$snd222\" = 1 ] && [ \"$wr321\" = 0 ]" "the socket's write() is one SEND, not also a WRITE (review V2); send() is one SEND"
    check "[ \"${own:-0}\" -ge 1 ]" "  ... the vfs hook counted the socket call as owned by the socket ($own)"
    check "[ \"$rcvb\" = 543 ] && [ \"${peek:-0}\" -ge 1 ]" "the receiver's RECVs add up to the 543 bytes sent, and the peek is flagged PEEK"
    check "[ \"${f_io:-0}\" -ge 2 ] && [ \"${f_net:-0}\" -ge 1 ]" "FILE records for the pipe's two ends (first I/O) and the sockets (network)"
    check "[ \"${nnet:-0}\" = 2 ] && [ \"${joined:-0}\" = 2 ]" "both TCP ends' FILE carry the cookie of their CONNECT and ACCEPT (ADR-0032; $joined of 2, NET cookies $nnet)"
    check "[ \"$rev\" = 0 ] && [ \"$unk\" = 0 ]" "every FLOW starts before it ends, and no start time was lost"
    check "[ \"$inv\" = 0 ] && [ \"$flost\" = 0 ] && [ \"$filost\" = 0 ] && [ \"$miss\" = 0 ]" "FLOW_STATS: none refused, none lost to the ring, no kernel skips"
    check "[ \"$relnone\" = 0 ]" "FLOW_STATS: every return found its call in its task's count (v_release_none ${relnone:-?})"
    st13=$(PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
print(wal.read_run(Path(sys.argv[1])).segments[0].meta.get('selftest.result', ''))" "$(ls -d "$T"/c13/*/ | head -1)")
    check "case \"$st13\" in *flow*) true;; *) false;; esac" "the flow self-test ran at load and passed (selftest.result: $st13)"
    rm -rf "$D13"
else
    echo "  SKIP (file identity not loadable here; CI and the VM run it)"
fi

echo "case 14: --flow with the first FILE of every file lost (--test-flow-file-fail-first): counted, DEGRADED, retried [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    "$B/p15d" --wal-dir "$T/c14" --flow --test-flow-file-fail-first --duration 120 --stats-ms 200 2>"$T/c14.err" &
    pid=$!
    if started "$T/c14.err"; then
        # three transfers on each end of a pipe and of a socketpair: the first finds its FILE lost,
        # the second registers the end again and writes its FILE, the third reuses it
        wl=$("$PY" - <<'WL'
import os, socket
r, w = os.pipe()
a, b = socket.socketpair()
for _ in range(3):
    assert os.write(w, b"p" * 1009) == 1009
    assert len(os.read(r, 1009)) == 1009
    assert a.send(b"s" * 503) == 503
    assert len(b.recv(503, socket.MSG_WAITALL)) == 503
print(os.getpid())
WL
)
    fi
    stopwait $pid; rc=$?
    RUN=$T/c14; inspect >"$T/c14.txt"; irc=$?
    c14=$(PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
run = wal.read_run(Path(sys.argv[1])); me = int(sys.argv[2] or 0)
bulk = list(run.ring_records(1))
filed = {r.f['fid'] for r in bulk if r.name == 'FILE'}
out = []
# the pipe's write and read ends (1009 bytes each), the socketpair's send and receive ends (503): by size
# too, since the interpreter's own reads of its modules and its write of the pid are FLOWs of this pid
for kind, n in ((2, 1009), (1, 1009), (4, 503), (3, 503)):
    fl = sorted((r for r in bulk if r.name == 'FLOW' and r.h['tgid'] == me and r.f['kind'] == kind and r.f['bytes'] == n),
                key=lambda r: r.f['last_ts'])
    f = [r.f['fid'] for r in fl]
    out.append(int(len(f) == 3 and f[0] not in filed and f[1] == f[2] and f[1] != f[0] and f[1] in filed))
st = [r for r in run.ring_records(2) if r.name == 'FLOW_STATS'][-1].f
print(*out, st['file_lost'], st['flow_lost'], st['flow_invalid'])" "$(ls -d "$T"/c14/*/ | head -1)" "${wl:-0}")
    read -r e_pw e_pr e_ss e_sr filost flost inv <<<"$c14"
    echo "  workload pid ${wl:-?}: lost-then-retried ends: pipe write $e_pw, read $e_pr, send $e_ss, receive $e_sr; FILE lost $filost"
    check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c14.txt" "a lost FILE: exit 3, the run DEGRADED, the books still closed, the WAL valid (rc $rc)"
    check "[ \"$e_pw\" = 1 ] && [ \"$e_pr\" = 1 ] && [ \"$e_ss\" = 1 ] && [ \"$e_sr\" = 1 ]" "each end: its first FLOW names an id with no FILE; its next two name a new id, whose FILE was written (the retry, review V3)"
    check "[ \"${filost:-0}\" -ge 4 ] && [ \"$flost\" = 0 ] && [ \"$inv\" = 0 ]" "FLOW_STATS: the four planted losses (and others') counted as file_lost, no FLOW lost, none refused"
else
    echo "  SKIP (file identity not loadable here; CI and the VM run it)"
fi

echo "case 15: no grace period at the end (--test-barrier-fail): the run says its end counts are not exact [t+${SECONDS}s]"
"$B/p15d" --wal-dir "$T/c15" $NET --duration 1 --test-barrier-fail 1 2>"$T/c15.err"; rc=$?
RUN=$T/c15; inspect >"$T/c15.txt" 2>&1; irc=$?
check "[ $rc -eq 3 ] && [ $irc -eq 0 ]" "exit 3 (DEGRADED), WAL valid (p15d $rc, inspect $irc)"
check "grep -q 'END: exit 3, state 1, invariant 1' $T/c15.txt && grep -q 'the end counts are not exact' $T/c15.txt" "END: DEGRADED, the books still close, the reason says the end counts are not exact"
check "grep -q 'code=barrier' $T/c15.err" "  ... and the log has the barrier's error, never a silent wait"

echo "case 16: --flow with three calls held open across the detach: a read, a write and a readv (p15_flow.h) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    held() {   # held NAME MODE [p15d options]: one run with the holder; MODE released feeds the read in the pause
        local name=$1 mode=$2; shift 2
        rm -f "$T/c16-hold.json"
        "$B/p15d" --wal-dir "$T/$name" --flow --duration 4 --stats-ms 200 "$@" 2>"$T/$name.err" &
        pid=$!
        hpid=
        if started "$T/$name.err"; then
            "$PY" daemon/tests/it_flow_open.py hold "$T" & hpid=$!
            for _ in $(seq 100); do [ -s "$T/c16-hold.json" ] && break; sleep 0.1; done
            if [ "$mode" = released ]; then
                for _ in $(seq 200); do grep -q 'code=test_pause phase=flow_cut' "$T/$name.err" 2>/dev/null && break; sleep 0.05; done
                kill -USR1 "$hpid"
            fi
        fi
        wait $pid; rc=$?
        [ -n "$hpid" ] && kill -TERM "$hpid" 2>/dev/null; wait "$hpid" 2>/dev/null
        RUN=$T/$name; inspect >"$T/$name.txt"; irc=$?
        check "[ $rc -eq 0 ] && [ $irc -eq 0 ] && [ -s $T/c16-hold.json ]" "exit 0, WAL valid, the holder ran (p15d $rc, inspect $irc)"
        check "grep -q 'END: exit 0, state 0, invariant 1' $T/$name.txt" "END: exit 0, RUNNING, the books close with calls open at the detach"
        while IFS= read -r line; do
            case "$line" in ok\ *) ok "${line#ok }";; FAIL\ *) bad "${line#FAIL }";; *) bad "unexpected checker output: $line";; esac
        done < <(PYTHONPATH=python "$PY" daemon/tests/it_flow_open.py check "$(ls -d "$T/$name"/*/ | head -1)" "$T" "$mode" 2>&1)
        [ $fail -eq 0 ] || grep -E "code=(end|barrier|fail)" "$T/$name.err" | tail -3
    }
    held c16 held
    echo "case 17: --flow with the held read released between the count and the detach (--test-flow-cut-pause-ms) [t+${SECONDS}s]"
    held c17 released --test-flow-cut-pause-ms 1500
else
    echo "  SKIP (the flow programs are not loadable here; CI and the VM run cases 16 and 17)"
fi

echo "case 18: three opens whose session return never runs, as a detach in flight leaves them (--test-open-end-mode 1; p15_file.h) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    # $1 name, $2 mode (lost | claimed), then p15d's extra options
    open_end() {
        local name=$1 mode=$2 hpid pid rc irc line; shift 2
        rm -rf "$T/$name.pid" "$T/$name.opened" "$T/$name.late"
        "$PY" daemon/tests/it_open_end.py hold "$T" "$name" & hpid=$!
        for _ in $(seq 100); do [ -s "$T/$name.pid" ] && break; sleep 0.1; done
        "$B/p15d" --wal-dir "$T/$name" --duration 4 --stats-ms 200 --test-open-end-tgid "$hpid" "$@" 2>"$T/$name.err" &
        pid=$!
        if started "$T/$name.err"; then
            kill -USR1 "$hpid"
            for _ in $(seq 100); do [ -d "$T/$name.opened" ] && break; sleep 0.1; done
            if [ "$mode" = claimed ]; then
                for _ in $(seq 200); do grep -q 'code=test_pause phase=flow_cut' "$T/$name.err" 2>/dev/null && break; sleep 0.05; done
                kill -USR2 "$hpid"
                for _ in $(seq 100); do [ -d "$T/$name.late" ] && break; sleep 0.1; done
            fi
        fi
        wait $pid; rc=$?
        kill -TERM "$hpid" 2>/dev/null; wait "$hpid" 2>/dev/null   # only now: the three files stay open to the end
        RUN=$T/$name; inspect >"$T/$name.txt"; irc=$?
        check "[ $rc -eq 0 ] && [ $irc -eq 0 ] && [ -d $T/$name.opened ]" "exit 0, WAL valid, the helper opened its files (p15d $rc, inspect $irc)"
        check "grep -q 'END: exit 0, state 0, invariant 1' $T/$name.txt" "END: exit 0, RUNNING, the session's book closes"
        while IFS= read -r line; do
            case "$line" in ok\ *) ok "${line#ok }";; FAIL\ *) bad "${line#FAIL }";; *) bad "unexpected checker output: $line";; esac
        done < <(PYTHONPATH=python "$PY" daemon/tests/it_open_end.py check "$(ls -d "$T/$name"/*/ | head -1)" "$T" "$name" "$mode" 2>&1)
        [ $fail -eq 0 ] || grep -E "code=(end|barrier|fail)" "$T/$name.err" | tail -3
    }
    open_end c18 lost --test-open-end-mode 1
    echo "case 19: three opens counted before their return runs, and two opens after the gate (--test-open-end-mode 2) [t+${SECONDS}s]"
    open_end c19 claimed --test-open-end-mode 2 --test-flow-cut-pause-ms 1500
else
    echo "  SKIP (file identity not loadable here; CI and the VM run cases 18 and 19)"
fi

echo "case 20: the end's iterator over planted open-file entries: it claims the opens in flight, once [t+${SECONDS}s]"
if "$B/test_open_iter" >"$T/c20.txt" 2>&1; then
    ok "$(tail -1 "$T/c20.txt")"
elif grep -q '^SKIP' "$T/c20.txt"; then
    if [ "${P15_IT_NET:-auto}" = 1 ]; then bad "the iterator could not be loaded here, and P15_IT_NET=1 requires it: $(tail -1 "$T/c20.txt")"
    else echo "  $(tail -1 "$T/c20.txt")"; fi
else
    bad "test_open_iter: $(grep -m3 FAIL "$T/c20.txt" | tr '\n' ' ')"
fi

# The self-check (ADR-0019 G4.4; canary.h, selfcheck.h). selfrec prints, from a run's daemon ring:
#   <SELF_STATS: runs missed late unfinished links link_checks links_missing want> then one word per
#   CANARY_MISS: R:<want>:<seen> (a record missing), L:<late_ms> (late), K:<index>:<name> (a link)
selfrec() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
d = list(wal.read_run(Path(sys.argv[1])).ring_records(2))
s = [r for r in d if r.name == 'SELF_STATS']
out = [str(s[-1].f[k]) for k in ('canary_runs', 'canary_missed', 'canary_late', 'canary_unfinished', 'links', 'link_checks', 'links_missing', 'canary_want')] if s else ['-'] * 8
for r in d:
    if r.name == 'CANARY_MISS':
        f = r.f
        out.append({1: f'R:{f[\"want\"]}:{f[\"seen\"]}', 2: f'L:{f[\"late_ms\"]}'}.get(f['kind'], 'K:%d:%s' % (f['link_index'], bytes(f['link_name']).rstrip(b'\\0').decode())))
print(' '.join(out))" "$(ls -d "$1"/*/ | head -1)"; }
selfrun() { local name=$1; shift; "$B/p15d" --wal-dir "$T/$name" $NET "$@" 2>"$T/$name.err"; rc=$?; RUN=$T/$name; inspect >"$T/$name.txt" 2>&1; irc=$?
    read -r s_runs s_missed s_late s_unf s_links s_checks s_gone s_want s_miss <<<"$(selfrec "$T/$name")"; }
# selfrun_until NAME PATTERN ARGS...: as selfrun, but p15d runs until its log matches PATTERN (the
# verdict the case stages), 60 s at most, then is stopped. A fixed duration let the VM's late
# wake-ups push the only verdict past the end of the run (case 23 in a mutant run, E-0320).
selfrun_until() { local name=$1 pat=$2 p; shift 2; "$B/p15d" --wal-dir "$T/$name" $NET --duration 120 "$@" 2>"$T/$name.err" & p=$!
    for _ in $(seq 600); do grep -qE "$pat" "$T/$name.err" 2>/dev/null && break; kill -0 $p 2>/dev/null || break; sleep 0.1; done
    stopwait $p; rc=$?; RUN=$T/$name; inspect >"$T/$name.txt" 2>&1; irc=$?
    read -r s_runs s_missed s_late s_unf s_links s_checks s_gone s_want s_miss <<<"$(selfrec "$T/$name")"; }

echo "case 21: the canary every second for 8 s: each one's records arrive, and every link is checked every tick (ADR-0019 G4.4) [t+${SECONDS}s]"
selfrun c21 --canary-s 1 --duration 8   # 8 s: at least two verdicts even when the VM wakes p15d late
echo "  canaries $s_runs (missed $s_missed, late $s_late, unfinished $s_unf), want mask $s_want; links $s_links, checks $s_checks, gone $s_gone"
check "[ $rc -eq 0 ] && [ $irc -eq 0 ] && grep -q 'END: exit 0, state 0, invariant 1' $T/c21.txt" "exit 0, WAL valid, RUNNING (p15d $rc, inspect $irc)"
check "[ \"\${s_runs:-0}\" -ge 2 ] && [ \"$s_missed\" = 0 ] && [ \"$s_late\" = 0 ] && [ -z \"$s_miss\" ]" "at least two canaries got a verdict, none missed, none late, no CANARY_MISS record"
check "[ \"\${s_links:-0}\" -ge 4 ] && [ \"\${s_checks:-0}\" -ge \"\${s_links:-1}\" ] && [ \"$s_gone\" = 0 ]" "every link checked, none gone"
if [ "$NET_OK" = 1 ]; then
    check "[ \"$s_want\" = 111 ]" "with file identity on, a canary must also cause its OPEN and runs of the open session and of file free (want 111 = 0x6f)"
else
    check "[ \"$s_want\" = 7 ]" "spine only: a canary must cause its FORK, EXEC and EXIT (want 7)"
fi

echo "case 22: a canary whose EXEC is never seen (--test-canary-blind 2): counted, logged, CANARY_MISS, DEGRADED [t+${SECONDS}s]"
selfrun_until c22 'code=canary_miss .*records missing' --canary-s 1 --test-canary-blind 2
check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c22.txt" "exit 3 (DEGRADED), WAL valid, the books still close: only the canary sees it (p15d $rc)"
check "[ \"\${s_missed:-0}\" -ge 1 ] && case \" $s_miss \" in *' R:'*) true;; *) false;; esac" "SELF_STATS counts the miss and a CANARY_MISS record of kind RECORD is written ($s_miss)"
check "PYTHONPATH=python $PY -c \"import sys; w, s = map(int, sys.argv[1].split(':')[1:]); sys.exit(0 if w & ~s == 2 else 1)\" \"\$(printf '%s\\n' $s_miss | grep -m1 '^R:')\"" "  ... whose masks say it is the EXEC that is missing"
check "grep -q 'code=canary_miss' $T/c22.err && grep -q 'records missing, mask 0x2' $T/c22.txt" "  ... the log has the error and END's reason names the mask"

echo "case 23: a stuck drain (3 s after every poll, --test-drain-pause-ms): the canary's records arrive late (ADR-0019 G4's confirmation) [t+${SECONDS}s]"
# A 3 s pause, so a canary judged at the next poll is 2 s late; the pause's overshoot is excused and
# its deliberate part does not count as a stall (p15_canary_paused). The run lasts until the LATE
# verdict is logged (selfrun_until), not a fixed time.
selfrun_until c23 'code=canary_miss .*records late' --canary-s 1 --test-drain-pause-ms 3000
echo "  canaries $s_runs (missed $s_missed, late $s_late, unfinished $s_unf); CANARY_MISS: ${s_miss:-none}"
check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c23.txt" "exit 3 (DEGRADED), WAL valid, nothing lost (p15d $rc)"
check "[ \"\${s_late:-0}\" -ge 1 ] && [ \"$s_missed\" = 0 ] && case \" $s_miss \" in *' L:'*) true;; *) false;; esac" "counted late, not missed, with a CANARY_MISS record of kind LATE ($s_miss)"

echo "case 24: one of p15d's links closed behind its back (--test-link-close 1): found at the next stats tick [t+${SECONDS}s]"
selfrun c24 --test-link-close 1 --duration 3
first=$(sed -n 's/.*code=links n=[0-9]* names=\([^,]*\).*/\1/p' "$T/c24.err")
check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1' $T/c24.txt" "exit 3 (DEGRADED), WAL valid (p15d $rc)"
check "[ \"$s_gone\" = 1 ] && [ -n \"$first\" ] && [ \"$s_miss\" = \"K:0:$first\" ]" "SELF_STATS counts one link gone, and one CANARY_MISS of kind LINK names it ($s_miss)"
check "grep -q 'code=link_gone' $T/c24.err" "  ... and the log has the error"

echo "case 25: the exec program's link closed with the canary on: the link check names it, and the canary misses its EXEC [t+${SECONDS}s]"
k=$(sed -n 's/.*code=links n=[0-9]* names=//p' "$T/c24.err" | tr ',' '\n' | grep -n -m1 '^spine_exec$' | cut -d: -f1)
selfrun_until c25 'code=canary_miss .*records missing' --canary-s 1 --test-link-close "${k:-0}"
check "[ -n \"$k\" ] && [ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c25.txt" "exit 3 (DEGRADED) with every book closed: a detached program breaks no book (F-05)"
check "case \" $s_miss \" in *\" K:$((${k:-1} - 1)):spine_exec \"*) true;; *) false;; esac" "the link check names spine_exec ($s_miss)"
check "[ \"\${s_missed:-0}\" -ge 1 ] && PYTHONPATH=python $PY -c \"import sys; w, s = map(int, sys.argv[1].split(':')[1:]); sys.exit(0 if w & ~s == 2 else 1)\" \"\$(printf '%s\\n' $s_miss | grep -m1 '^R:')\"" "and the canary, on its own evidence, misses exactly its EXEC"

echo "case 26: the open-file map's size comes from the host and is in the header (decision 103) [t+${SECONDS}s]"
hdr() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
m = wal.read_run(Path(sys.argv[1])).segments[0].meta
print(m.get('config.file_map_entries', '-'), '|', m.get('file_map.sized_by', '-'))" "$(ls -d "$1"/*/ | head -1)"; }
read -r c26n _ c26by <<<"$(hdr "$T/c21")"
echo "  not given: $c26n entries, sized by: $c26by"
check "[ \"\${c26n:-0}\" -ge 65536 ] && [ \"\${c26n:-0}\" -le 4194304 ] && case \"$c26by\" in host:*) true;; *) false;; esac" "without the option the size is computed from the host, at least the old fixed 65,536, and the header says from what"
"$B/p15d" --wal-dir "$T/c26" $NET --file-map-entries 2048 --duration 1 2>"$T/c26.err"; rc=$?
read -r c26n _ c26by <<<"$(hdr "$T/c26")"
check "[ $rc -eq 0 ] && [ \"$c26n\" = 2048 ] && [ \"$c26by\" = option ]" "with --file-map-entries 2048 the header says 2048, sized by the option"

echo "case 27: a full open-file map is a state of the run: one process opens 3000 files into a map of 1024 (F-04) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    D27=$(mktemp -d /tmp/p15d-it27-XXXXXX)
    "$B/p15d" --wal-dir "$T/c27" --file-map-entries 1024 --duration 120 --stats-ms 200 2>"$T/c27.err" &
    pid=$!
    if started "$T/c27.err"; then
        ( ulimit -n 4096; "$PY" -c "
import os, sys, time
fds = [os.open(os.path.join(sys.argv[1], 'f%d' % i), os.O_WRONLY | os.O_CREAT, 0o600) for i in range(3000)]
time.sleep(1)" "$D27" )
    fi
    stopwait $pid; rc=$?
    RUN=$T/c27; inspect >"$T/c27.txt" 2>&1; irc=$?
    c27=$(PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
fs = [r for r in wal.read_run(Path(sys.argv[1])).ring_records(2) if r.name == 'FILE_STATS'][-1].f
print(fs['file_map_full'], fs['file_map_entries'])" "$(ls -d "$T"/c27/*/ | head -1)")
    read -r c27full c27n <<<"$c27"
    rm -rf "$D27"
    check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c27.txt" "exit 3 (DEGRADED), WAL valid, every book closed (p15d $rc)"
    check "[ \"\${c27full:-0}\" -gt 0 ] && [ \"$c27n\" = 1024 ]" "FILE_STATS counts the opens that found the map full ($c27full) and reports its size ($c27n)"
    check "grep -q 'the open-file map is full' $T/c27.txt" "END's reason says the open-file map is full"
else
    echo "  SKIP (file identity not loadable here; CI and the VM run case 27)"
fi

# The WAL's free-space guard (F-02; daemon/space.h). spacerec prints, from a run's daemon ring:
#   <levels seen, in order, deduplicated> <last level> <spine_shed> <bulk_shed> <nospace> <fork_shed> <exit_shed>
spacerec() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
ws = [r.f for r in wal.read_run(Path(sys.argv[1])).ring_records(2) if r.name == 'WAL_SPACE']
lv = []
for f in ws:
    if not lv or lv[-1] != f['level']: lv.append(f['level'])
last = ws[-1] if ws else None
print(','.join(map(str, lv)) or '-', last['level'] if last else '-', last['spine_shed'] if last else 0,
      last['bulk_shed'] if last else 0, last['nospace'] if last else 0, last['fork_shed'] if last else 0,
      last['exit_shed'] if last else 0)" "$(ls -d "$1"/*/ | head -1)"; }
# the reader's process-tree check (python/p15/reconcile.py, ADR-0023) on a run: its verdict, one word
treecheck() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import trace
print(trace.load(Path(sys.argv[1])).recon.verdict.replace(' ', '_'))" "$(ls -d "$1"/*/ | head -1)"; }
true_after() { PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
run = wal.read_run(Path(sys.argv[1])); t = int(sys.argv[2])
print(sum(1 for r in run.ring_records(0) if r.name == 'EXEC' and r.var['filename'] == b'/bin/true' and r.h['ts_ns'] > t))" "$(ls -d "$1"/*/ | head -1)" "$2"; }
boot_ns() { awk '{printf "%d", $1 * 1e9}' /proc/uptime; }

echo "case 28: the disk fills while p15d runs, guard on: bulk shed, then the spine, then space comes back (F-02) [t+${SECONDS}s]"
D28=$T/disk28
mkdir -p "$D28" && mount -t tmpfs -o size=48m tmpfs "$D28"
dd if=/dev/zero of="$D28/fill1" bs=1M count=20 status=none
"$B/p15d" --wal-dir "$D28/wal" $NET --wal-space-low-mb 24 --wal-space-reserve-mb 12 --duration 120 --stats-ms 200 \
    2>"$T/c28.err" &
pid=$!
# Each step waits for p15d to log the level it causes (code=wal_space, writer.c space_changed),
# not for a fixed time: the guard reads free space once per writer loop, and on the VM a loop can
# come a second late (E-0317). 30 s at most per step, then the case goes on and its checks fail.
level28() { for _ in $(seq 300); do grep -q "code=wal_space level=$1 " "$T/c28.err" && return 0; sleep 0.1; done
            echo "  (p15d did not log level $1 within 30 s)"; return 1; }
if started "$T/c28.err"; then
    sleep 1
    dd if=/dev/zero of="$D28/fill2" bs=1M count=8 status=none        # about 20 MiB free: below low
    level28 shed_bulk
    dd if=/dev/zero of="$D28/fill3" bs=1M count=10 status=none       # about 10 MiB free: below the reserve
    level28 shed_all
    storm 300                                                       # spine records the guard must shed
    rm -f "$D28/fill1" "$D28/fill2" "$D28/fill3"                    # space comes back
    level28 ok
    t_back=$(boot_ns)
    storm 100                                                       # written again
fi
stopwait $pid; rc=$?
RUN=$D28/wal; inspect >"$T/c28.txt" 2>&1; irc=$?
read -r lv28 last28 sp28 bk28 ns28 fk28 ex28 <<<"$(spacerec "$D28/wal")"
tc28=$(treecheck "$D28/wal")
back28=$(true_after "$D28/wal" "${t_back:-0}")
echo "  levels $lv28 (1 ok, 2 shed bulk, 3 shed all), last $last28; shed spine $sp28, bulk $bk28; refused batches $ns28; /bin/true after the space came back: $back28"
check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c28.txt" "exit 3 (DEGRADED), WAL valid in both readers, books closed with the shed records counted (p15d $rc)"
check "case \"$lv28\" in *2*3*1) true;; *) false;; esac && [ \"$last28\" = 1 ]" "WAL_SPACE records the levels in order: shed bulk, shed all, then ok again ($lv28)"
check "[ \"\${sp28:-0}\" -gt 0 ] && [ \"\${ns28:-1}\" = 0 ]" "spine records were shed at the reserve ($sp28), and the disk never had to refuse a batch"
check "[ \"\${back28:-0}\" -ge 100 ]" "after the space came back every exec is written again ($back28 of the last 100)"
check "[ \"\${fk28:-0}\" -gt 0 ] && [ \"\${ex28:-0}\" -gt 0 ] && [ \$((fk28 + ex28)) -le \"\${sp28:-0}\" ]" "the shed FORKs ($fk28) and EXITs ($ex28) are counted by type, within the spine's shed ($sp28)"
check "[ \"$tc28\" != INVALID ]" "the reader's process-tree check counts the shed FORKs and EXITs as losses, so it is not INVALID ($tc28)"
check "grep -q 'code=wal_space level=shed_all' $T/c28.err && grep -q 'disk is low' $T/c28.txt" "the log says so, and END's reason names the low disk"
umount "$D28"

echo "case 29: the guard off, the disk really full: a refused batch is taken back, the WAL stays valid, p15d goes on (F-02) [t+${SECONDS}s]"
D29=$T/disk29
mkdir -p "$D29" && mount -t tmpfs -o size=8m tmpfs "$D29"
"$B/p15d" --wal-dir "$D29/wal" $NET --wal-space-guard 0 --duration 120 --stats-ms 200 --batch-kb 64 2>"$T/c29.err" &
pid=$!
if started "$T/c29.err"; then
    sleep 0.5
    dd if=/dev/zero of="$D29/fill" bs=64k count=1000 status=none 2>/dev/null   # fills the disk to the last block
    storm 600                                                       # batches the disk must refuse
    sleep 1
    rm -f "$D29/fill"
    sleep 1
    t_back=$(boot_ns)
    storm 100
fi
stopwait $pid; rc=$?
RUN=$D29/wal; inspect >"$T/c29.txt" 2>&1; irc=$?
read -r lv29 last29 sp29 bk29 ns29 fk29 ex29 <<<"$(spacerec "$D29/wal")"
back29=$(true_after "$D29/wal" "${t_back:-0}")
echo "  refused batches $ns29; shed spine $sp29; /bin/true after the space came back: $back29"
check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c29.txt" "exit 3 (DEGRADED), not INVALID; the WAL scans whole in both readers; books closed (p15d $rc)"
check "[ \"\${ns29:-0}\" -gt 0 ] && [ \"\${sp29:-0}\" -gt 0 ]" "the disk refused batches ($ns29) and their spine records are counted shed ($sp29)"
check "[ \"\${back29:-0}\" -ge 100 ]" "after the space came back p15d writes again ($back29 of the last 100)"
umount "$D29"

echo "case 30: a flood of one-byte transfers beside a process that opens files and connects: only FLOWs are lost (F-01, ADR-0051 draft) [t+${SECONDS}s]"
if [ "$NET_OK" = 1 ]; then
    D30=$(mktemp -d /tmp/p15d-it30-XXXXXX); D30=$(realpath "$D30")
    # The overflow and the reserve both forced, not left to timing (the VM's first sweep saw a run in
    # which p15d, at SCHED_FIFO, drained the 64 KiB ring in time: no FLOW lost). The drain pauses
    # 20 ms after every poll, so the ring (about 680 FLOWs) fills between polls; the writer takes
    # 100 ms a 64 KiB batch, slower than the drain, so the queue fills and FLOW must leave its reserve.
    "$B/p15d" --wal-dir "$T/c30" --flow --duration 120 --stats-ms 200 --flow-ring-kb 64 --batch-kb 64 \
        --test-drain-pause-ms 20 --test-writer-batch-ms 100 2>"$T/c30.err" &
    pid=$!
    if started "$T/c30.err"; then
        dd if=/dev/zero of=/dev/null bs=1 count=4000000 status=none &
        flood=$!
        sleep 0.5
        # the victim: 300 files created and closed, and 30 connects to a listener, during the flood
        vic=$("$PY" - "$D30" <<'WL'
import os, socket, sys, time
d = sys.argv[1]
srv = socket.socket(); srv.bind(("127.0.0.1", 0)); srv.listen(64)
for i in range(300):
    fd = os.open(f"{d}/v{i}", os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    if i % 10 == 0:
        c = socket.create_connection(srv.getsockname()); a, _ = srv.accept(); c.close(); a.close()
    time.sleep(0.005)
print(os.getpid())
WL
)
        kill "$flood" 2>/dev/null; wait "$flood" 2>/dev/null
    fi
    stopwait $pid; rc=$?
    RUN=$T/c30; inspect >"$T/c30.txt"; irc=$?
    c30=$(PYTHONPATH=python "$PY" -c "
import sys; from pathlib import Path; from p15 import wal
run = wal.read_run(Path(sys.argv[1])); me = int(sys.argv[2] or 0); d = sys.argv[3].encode()
bulk = list(run.ring_records(1)); dm = list(run.ring_records(2))
opens = {r.f['fid'] for r in bulk if r.name == 'OPEN' and r.h['tgid'] == me and r.var.get('path', b'').startswith(d + b'/v')}
closes = sum(1 for r in bulk if r.name == 'CLOSE' and r.f['fid'] in opens)
conns = sum(1 for r in bulk if r.name == 'NET' and r.h['tgid'] == me and r.f['op'] == 1)
last = lambda n: [r for r in dm if r.name == n][-1].f
fs, fl, ns, ring = last('FILE_STATS'), last('FLOW_STATS'), last('NET_STATS'), last('FLOW_RING')
lost_id = fs['open_lost'] + fs['close_lost'] + fs['backing_lost'] + fs['verdict_lost'] + fs['missing_lost']
print(len(opens), closes, conns, fl['flow_lost'], lost_id, ns['net_reserve_failed'], ring['deferred'],
      max(r.f['fill_max'] for r in dm if r.name == 'FLOW_RING'), ring['keep_batches'])" \
      "$(ls -d "$T"/c30/*/ | head -1)" "${vic:-0}" "$D30")
    read -r o30 cl30 cn30 fl30 id30 nl30 df30 fm30 kp30 <<<"$c30"
    echo "  victim ${vic:-?}: OPEN $o30 of 300, CLOSE $cl30, CONNECT $cn30 of 30; FLOW lost $fl30; identity lost $id30, NET lost $nl30; FLOW ring: fill max $fm30 bytes, deferred $df30 polls, keep $kp30 batches"
    check "[ $rc -eq 3 ] && [ $irc -eq 0 ] && grep -q 'END: exit 3, state 1, invariant 1' $T/c30.txt" "exit 3 (DEGRADED by the lost FLOWs), WAL valid in both readers, books closed (rc $rc)"
    check "[ \"\${fl30:-0}\" -gt 0 ]" "the flood overflowed FLOW's ring: FLOWs lost and counted ($fl30)"
    check "[ \"\${id30:-1}\" = 0 ] && [ \"\${nl30:-1}\" = 0 ]" "no identity or NET record was lost: they are on the bulk ring, which the flood does not touch"
    check "[ \"\${o30:-0}\" = 300 ] && [ \"\${cl30:-0}\" = 300 ] && [ \"\${cn30:-0}\" = 30 ]" "the victim's 300 OPENs, their 300 CLOSEs and its 30 connects are all in the WAL"
    check "[ \"\${fm30:-0}\" -gt 0 ] && [ \"\${kp30:-0}\" -ge 1 ]" "FLOW_RING says the ring filled ($fm30 bytes at most) and how many batches FLOW leaves free ($kp30)"
    check "[ \"\${df30:-0}\" -gt 0 ]" "the drain left FLOWs in their ring to keep batches free for the other rings ($df30 polls)"
    rm -rf "$D30"
else
    echo "  SKIP (the flow programs are not loadable here; CI and the VM run it)"
fi

echo "case 4: a bad flag [t+${SECONDS}s]"
"$B/p15d" --wal-dir "$T/c4" --bogus 2>/dev/null; rc=$?
check "[ $rc -eq 64 ]" "exit 64 (usage)"

rm -rf "$T"
echo "it_p15d: $([ $fail -eq 0 ] && echo PASS || echo FAIL) ($fail failed checks)"
[ $fail -eq 0 ]
