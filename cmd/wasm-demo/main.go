//go:build js && wasm

package main

import (
	"syscall/js"

	"github.com/jmjlabs/net-dns-forwarder/internal/demo"
)

func main() {
	engine := demo.NewEngine()
	js.Global().Set("jmjDemoDispatch", js.FuncOf(func(this js.Value, args []js.Value) any {
		input := "{}"
		if len(args) > 0 {
			input = args[0].String()
		}
		return engine.DispatchJSON(input)
	}))
	select {}
}
