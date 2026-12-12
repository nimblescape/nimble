package piv

// Exchange sends one command with instruction ins and data, for the tests of chains.
func Exchange(c *Card, ins byte, data []byte) ([]byte, error) {
	return c.command("TEST", 0x00, ins, 0x00, 0x00, data)
}
