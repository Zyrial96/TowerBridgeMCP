package main

import "testing"

func TestAutoInheritance(t *testing.T) {
	a := "O:SYG:SYD:(A;ID;FA;;;SY)"
	if !equivalentDescriptor(a, "O:SYG:SYD:AI(A;ID;FA;;;SY)") {
		t.Fatal("autoinherit")
	}
	for _, b := range []string{"O:SYG:SYD:PAI(A;ID;FA;;;SY)", "O:SYG:SYD:AI(A;;FA;;;SY)", "O:SYG:SYD:AI(A;ID;FA;;;BU)", "O:BAG:SYD:AI(A;ID;FA;;;SY)"} {
		if equivalentDescriptor(a, b) {
			t.Fatal("accepted changed DACL")
		}
	}
}
