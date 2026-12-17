;; evil fixture: the stack-pointer global is exported (host-visible mutable state) -> ERR_WASM_GLOBAL_FORBIDDEN
(module
  (memory (export "memory") 16 16)
  (global (export "sp") (mut i32) (i32.const 32768))
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32) i32.const 0))
