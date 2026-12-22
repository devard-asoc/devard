package config

func check(status int, read func() int) bool {
	// ruleid: appsec.logic.common.disjoint-equalities
	both := status == 200 && status == 201
	// ruleid: appsec.logic.common.disjoint-inequalities
	either := status != 200 || status != 201
	// ruleid: appsec.logic.common.empty-range
	empty := status <= 4 && status > 4
	// ruleid: appsec.logic.common.repeated-branch
	if status == 1 { return both } else if status == 1 { return either }
	// ok: appsec.logic.common.repeated-branch
	if read() == 1 { return true } else if read() == 1 { return false }
	// ok: appsec.logic.common.disjoint-inequalities
	if status != 200 && status != 201 { return false }
	return empty
}
