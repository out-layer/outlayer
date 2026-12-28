;; A wasm32-wasip1 module for `tests/worker_limits_e2e.sh` (W15): its START
;; function — run while the module is instantiated, before `_start` — counts
;; 50 000 000 down to zero (five metered operators an iteration: about
;; 250 000 000 instructions), then executes `unreachable`. The run traps in
;; its own code, well inside its compute and time limits: it is billed what it
;; consumed, never the penalty. `_start` itself does nothing.
;;
;; Built by the suite: `wasm-tools parse p1-start-burn.wat -o <out>.wasm`.
(module
  (memory (export "memory") 1)
  (func $burn (local $i i32)
    (local.set $i (i32.const 50000000))
    (loop $count
      (br_if $count (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))
    unreachable)
  (func (export "_start"))
  (start $burn))
