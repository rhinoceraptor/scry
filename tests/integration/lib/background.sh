#!/bin/sh
# background DIR CMD...: starts CMD in the background, with its output in
# DIR/out, its process ID in DIR/pid and, once it exits, its exit status in
# DIR/status. The process ID is CMD's own (the shell execs it), so signals
# sent to it reach CMD. Returns once DIR/pid is written.
dir=$1
shift
(
  sh -c 'echo $$ > "$0/pid"; exec "$@"' "$dir" "$@" > "$dir/out" 2>&1 < /dev/null
  echo $? > "$dir/status"
) > /dev/null 2>&1 &
while [ ! -s "$dir/pid" ]; do sleep 0.05; done
