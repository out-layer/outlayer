;; A wasm32-wasip1 module for `tests/worker_limits_e2e.sh` (L10): its START
;; function — run while the module is instantiated, before `_start` — waits
;; 600 s in `poll_oneoff` on a monotonic clock. The guest is then suspended in a
;; host await, where the epoch deadline cannot reach it; only the worker's
;; wall-clock bound around instantiation and `_start` together ends the run.
;; `_start` itself does nothing.
;;
;; Built by the suite: `wasm-tools parse p1-start-wait.wat -o <out>.wasm`.
(module
  (import "wasi_snapshot_preview1" "poll_oneoff"
    (func $poll_oneoff (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func $wait
    ;; One subscription at 0 (48 bytes): userdata u64 @0, tag u8 @8 (0 = clock),
    ;; clock id u32 @16 (1 = monotonic), timeout u64 @24 (ns, relative),
    ;; precision u64 @32, flags u16 @40.
    (i64.store (i32.const 0) (i64.const 1))
    (i32.store8 (i32.const 8) (i32.const 0))
    (i32.store (i32.const 16) (i32.const 1))
    (i64.store (i32.const 24) (i64.const 600000000000))
    (i64.store (i32.const 32) (i64.const 0))
    (i32.store16 (i32.const 40) (i32.const 0))
    ;; The event goes to 64, the count of events to 128.
    (drop (call $poll_oneoff (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 128))))
  (func (export "_start"))
  (start $wait))
