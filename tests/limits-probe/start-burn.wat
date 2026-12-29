;; A component for `tests/worker_limits_e2e.sh` (W15): its core module's START
;; function — run while the component is instantiated, before `run` — counts
;; 50 000 000 down to zero (five metered operators an iteration: about
;; 250 000 000 instructions), then executes `unreachable`. The run traps in
;; its own code, well inside its compute and time limits, while it is still
;; being instantiated: it is billed its whole limit, not as a penalty. `run`
;; itself does nothing.
;;
;; Built by the suite: `wasm-tools parse start-burn.wat -o <out>.wasm`.
(component
  (core module $m
    (func $burn (local $i i32)
      (local.set $i (i32.const 50000000))
      (loop $count
        (br_if $count (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))
      unreachable)
    (start $burn)
    (func (export "run") (result i32) (i32.const 0)))
  (core instance $i (instantiate $m))
  (func $run (result (result)) (canon lift (core func $i "run")))
  (instance $cli (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $cli)))
