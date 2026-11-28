// SPDX-License-Identifier: Apache-2.0
package anonmetrics

import "testing"

func TestSetEnabled(t *testing.T) {
	c := NewCollector(true, "", "test")
	if !c.IsEnabled() {
		t.Fatal("collector should start enabled")
	}
	c.SetEnabled(false)
	if c.IsEnabled() {
		t.Error("SetEnabled(false) did not disable")
	}
	c.SetEnabled(true)
	if !c.IsEnabled() {
		t.Error("SetEnabled(true) did not re-enable")
	}
}
