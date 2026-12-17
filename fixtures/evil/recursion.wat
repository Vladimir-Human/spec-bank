;; evil fixture: mutual recursion (func 0 -> func 1 -> func 0, unbounded stack) -> ERR_WASM_RECURSION
(module
  (memory (export "memory") 16 16)
  (global (mut i32) (i32.const 32768))
  (func (param i32) (result i32)
    local.get 0
    i32.eqz
    if (result i32)
      i32.const 0
    else
      local.get 0
      i32.const 1
      i32.sub
      call 1
    end)
  (func (param i32) (result i32) local.get 0 call 0)
  (func (export "slot_abi_version") (result i32) i32.const 1)
  (func (export "slot_cap_flags") (result i32) i32.const 3)
  (func (export "slot_in_ptr") (result i32) i32.const 32768)
  (func (export "slot_in_cap") (result i32) i32.const 131072)
  (func (export "slot_out_ptr") (result i32) i32.const 163840)
  (func (export "slot_out_cap") (result i32) i32.const 262144)
  (func (export "slot_reset"))
  (func (export "slot_eval") (param i32) (result i32) local.get 0 call 0))
