;; A component for `tests/worker_limits_e2e.sh` (W11): its core module's START
;; function — run while the component is instantiated, before `run` — blocks
;; 600 s on a `subscribe-duration` pollable. The guest is then suspended in a
;; host await, where the epoch deadline cannot reach it; only the worker's
;; wall-clock bound around instantiation and `run` together ends the run.
;; `run` itself does nothing.
;;
;; Built by the suite: `wasm-tools parse start-wait.wat -o <out>.wasm`.
(component
  (import "wasi:io/poll@0.2.0" (instance $poll
    (export "pollable" (type (sub resource)))
    (export "[method]pollable.block" (func (param "self" (borrow 0))))))
  (alias export $poll "pollable" (type $pollable))
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clock
    (alias outer 1 $pollable (type))
    (export "pollable" (type (eq 0)))
    (export "subscribe-duration" (func (param "when" u64) (result (own 1))))))
  (core func $subscribe (canon lower (func $clock "subscribe-duration")))
  (core func $block (canon lower (func $poll "[method]pollable.block")))
  (core instance $host
    (export "subscribe" (func $subscribe))
    (export "block" (func $block)))
  (core module $m
    (import "host" "subscribe" (func $subscribe (param i64) (result i32)))
    (import "host" "block" (func $block (param i32)))
    (func $wait (call $block (call $subscribe (i64.const 600000000000))))
    (start $wait)
    (func (export "run") (result i32) (i32.const 0)))
  (core instance $i (instantiate $m (with "host" (instance $host))))
  (func $run (result (result)) (canon lift (core func $i "run")))
  (instance $cli (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $cli)))
