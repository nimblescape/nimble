# prompt

Package `prompt` asks a person questions on a terminal:

| Function | Asks for |
| --- | --- |
| `Input` | one line of text, with an editable default and a validator |
| `Secret` | a value that the screen shows only as `*` |
| `Confirm` | yes or no |
| `Select` | one option of a list |
| `MultiSelect` | several options of a list |

The lists filter their options while the person types. An option can have a note, which
stands in a column after the options and which the filter matches as well.

The prompts draw on the error output, so that the standard output of a program keeps only
its results. Esc, Ctrl+C and Ctrl+D cancel a prompt, and so does the end of the input. A
cancelled prompt returns `prompt.ErrCancelled` and never takes its default. Colors follow
[NO_COLOR](https://no-color.org).

The only dependency is [golang.org/x/term](https://pkg.go.dev/golang.org/x/term). The
package is tested on Linux and macOS.

```go
name, err := prompt.Input("Name:", "main", nil)
if errors.Is(err, prompt.ErrCancelled) {
	return nil
}
i, err := prompt.Select(prompt.List{
	Message: "Pick a tool:",
	Options: []string{"go", "git", "task"},
	Notes:   []string{"the Go toolchain", "version control", "the task runner"},
})
```

The package documentation lists all keys: `go doc github.com/nimblescape/prompt`.

## License

[MIT](LICENSE)
