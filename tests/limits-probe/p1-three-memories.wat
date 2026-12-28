;; A wasm32-wasip1 module for `tests/worker_limits_e2e.sh` (W18): three linear
;; memories, each grown 1 MiB at a time until the worker refuses, then each
;; filled whole so that every page it holds is touched. The run's memories
;; share one bound, so together they hold at most the run's memory: stdout is
;; `bounded` when their pages add up to at most 1024 MiB, `unbounded` past it.
;;
;; Built by the suite: `wasm-tools parse p1-three-memories.wat -o <out>.wasm`.
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory $a (export "memory") 1)
  (memory $b 0)
  (memory $c 0)
  (data (memory $a) (i32.const 16) "boundedunbounded")
  (func (export "_start")
    (local $pages i32)
    (loop $ga (br_if $ga (i32.ne (memory.grow $a (i32.const 16)) (i32.const -1))))
    (loop $gb (br_if $gb (i32.ne (memory.grow $b (i32.const 16)) (i32.const -1))))
    (loop $gc (br_if $gc (i32.ne (memory.grow $c (i32.const 16)) (i32.const -1))))
    (memory.fill $b (i32.const 0) (i32.const 1) (i32.mul (memory.size $b) (i32.const 65536)))
    (memory.fill $c (i32.const 0) (i32.const 1) (i32.mul (memory.size $c) (i32.const 65536)))
    (memory.fill $a (i32.const 64) (i32.const 1) (i32.sub (i32.mul (memory.size $a) (i32.const 65536)) (i32.const 64)))
    (local.set $pages (i32.add (memory.size $a) (i32.add (memory.size $b) (memory.size $c))))
    ;; iovec at 0: buf, len
    (if (i32.le_u (local.get $pages) (i32.const 16384))
      (then (i32.store $a (i32.const 0) (i32.const 16)) (i32.store $a (i32.const 4) (i32.const 7)))
      (else (i32.store $a (i32.const 0) (i32.const 23)) (i32.store $a (i32.const 4) (i32.const 9))))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))))
