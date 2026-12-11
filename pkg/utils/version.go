package utils

import (
	"log"
	"strconv"
	"strings"
)

// reference : https://github.com/michelia/uversion/blob/a1caf6fb6aad0a4e92b2c51e097f33518e2ff8da/version_compare.go

// vCompareSlice operator为 < <= > >= = ==
func vCompareSlice(v1s []string, operator string, v2s []string) bool {
	switch operator {
	case "<", "<=", ">", ">=", "==":
	default:
		log.Print("不合法的比较符")
		return false
	}
	l := len(v1s)
	switch {
	case len(v1s) > len(v2s):
		l = len(v1s)
		diff := len(v1s) - len(v2s)
		for i := 0; i < diff; i++ {
			v2s = append(v2s, "0")
		}
	case len(v1s) < len(v2s):
		l = len(v2s)
		diff := len(v2s) - len(v1s)
		for i := 0; i < diff; i++ {
			v1s = append(v1s, "0")
		}
	}
	cmp := 0
	for i := 0; i < l; i++ {
		if c := compareVersionSegment(v1s[i], v2s[i]); c != 0 {
			cmp = c
			break
		}
	}
	switch operator {
	case "<":
		return cmp < 0
	case "<=":
		return cmp <= 0
	case ">":
		return cmp > 0
	case ">=":
		return cmp >= 0
	default:
		return cmp == 0
	}
}

// compareVersionSegment 比较单个版本段：两边都是数字时按数值比较（"05" 与 "5" 相等），
// 否则按字符串比较。
func compareVersionSegment(s1, s2 string) int {
	n1, err1 := strconv.Atoi(s1)
	n2, err2 := strconv.Atoi(s2)
	if err1 != nil || err2 != nil {
		return strings.Compare(s1, s2)
	}
	switch {
	case n1 < n2:
		return -1
	case n1 > n2:
		return 1
	}
	return 0
}

// Compare operator为 < <= > >= ==
func Compare(v1, operator, v2 string) bool {
	if len(v1) == 0 || len(v2) == 0 || len(operator) == 0 {
		return false
	}
	v1s := strings.Split(v1, ".")
	v2s := strings.Split(v2, ".")
	return vCompareSlice(v1s, operator, v2s)
}

// Between operator为 < <= > >= ==
func Between(v1, o1, v, o2, v2 string) bool {
	v1s := strings.Split(v1, ".")
	vs := strings.Split(v, ".")
	v2s := strings.Split(v2, ".")
	if vCompareSlice(v1s, o1, vs) && vCompareSlice(vs, o2, v2s) {
		return true
	}
	return false
}
