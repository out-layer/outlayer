;; A component for `tests/worker_limits_e2e.sh` (W18): three core modules, each
;; with its own linear memory. A run has one memory, held to its limit, so the
;; component is refused at instantiation and none of its code runs; `run`
;; would succeed if it did.
;;
;; Built by the suite: `wasm-tools parse three-memories.wat -o <out>.wasm`.
(component
  (core module $a (memory (export "m") 1))
  (core module $b (memory (export "m") 1))
  (core instance (instantiate $a))
  (core instance (instantiate $b))
  (core module $m (memory 1) (func (export "run") (result i32) (i32.const 0)))
  (core instance $i (instantiate $m))
  (func $run (result (result)) (canon lift (core func $i "run")))
  (instance $cli (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $cli)))
