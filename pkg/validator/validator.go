package validator

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/google/cel-go/cel"
	"github.com/zan8in/afrog/v3/pkg/poc"
	exprpb "google.golang.org/genproto/googleapis/api/expr/v1alpha1"
	"gopkg.in/yaml.v2"
)

type ValidationError struct {
	File    string
	Line    int
	Column  int
	Message string
}

func (e *ValidationError) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("%s:%d:%d: %s", e.File, e.Line, e.Column, e.Message)
	}
	return fmt.Sprintf("%s: %s", e.File, e.Message)
}

type ValidationResult struct {
	File   string
	Passed bool
	Errors []ValidationError
}

// ValidatePocFiles 验证POC文件或目录
func ValidatePocFiles(target string) error {
	var files []string

	// 收集YAML文件
	err := filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() && (strings.HasSuffix(path, ".yaml") || strings.HasSuffix(path, ".yml")) {
			files = append(files, path)
		}
		return nil
	})

	if err != nil {
		return fmt.Errorf("failed to walk directory: %v", err)
	}

	if len(files) == 0 {
		return fmt.Errorf("no YAML files found in %s", target)
	}

	// 验证每个文件
	var hasErrors bool
	var results []ValidationResult
	var failedResults []ValidationResult

	for _, file := range files {
		result := validateSinglePocFile(file)
		results = append(results, result)

		if result.Passed {
			fmt.Printf("✅ %s: validation passed\n", file)
		} else {
			hasErrors = true
			failedResults = append(failedResults, result)
		}
	}

	if hasErrors {
		// 统计失败和成功的文件数量
		var failedCount, passedCount int
		for _, result := range results {
			if result.Passed {
				passedCount++
			} else {
				failedCount++
			}
		}

		fmt.Printf("\n⚠️  Validation completed with errors:\n")
		fmt.Printf("   Total files: %d\n", len(files))
		fmt.Printf("   Passed: %d\n", passedCount)
		fmt.Printf("   Failed: %d\n", failedCount)

		fmt.Printf("\n📋 Failed PoCs:\n")
		for _, result := range failedResults {
			fmt.Printf("❌ %s: validation failed\n", result.File)
			for _, err := range result.Errors {
				fmt.Printf("   %s\n", err.Error())
			}
		}

		return fmt.Errorf("validation failed for %d out of %d files", failedCount, len(files))
	}

	fmt.Printf("\n🎉 All %d files validated successfully!\n", len(files))
	return nil
}

// validateSinglePocFile 验证单个POC文件
func validateSinglePocFile(filePath string) ValidationResult {
	content, err := os.ReadFile(filePath)
	if err != nil {
		return ValidationResult{
			File:   filePath,
			Passed: false,
			Errors: []ValidationError{
				{File: filePath, Message: fmt.Sprintf("failed to read file: %v", err)},
			},
		}
	}
	return ValidatePocContent(filePath, content)
}

// ValidatePocContent 校验一段 POC YAML 内容（不落盘），返回结构化结果。
// name 仅用于错误信息里的文件名占位（Web 编辑器场景传 "editor" 即可）。
func ValidatePocContent(name string, content []byte) ValidationResult {
	result := ValidationResult{
		File:   name,
		Passed: true,
		Errors: []ValidationError{},
	}

	var pocData poc.Poc
	if err := yaml.UnmarshalStrict(content, &pocData); err != nil {
		result.Passed = false
		result.Errors = append(result.Errors, parseYamlStrictErrors(name, string(content), err)...)
		return result
	}

	// POC结构验证
	if errs := validatePocStructure(&pocData, name); len(errs) > 0 {
		result.Passed = false
		result.Errors = append(result.Errors, errs...)
	}

	// Expression语法验证
	if errs := validateExpressions(&pocData, name, string(content)); len(errs) > 0 {
		result.Passed = false
		result.Errors = append(result.Errors, errs...)
	}

	// 占位符变量验证
	if errs := validatePlaceholders(&pocData, name, string(content)); len(errs) > 0 {
		result.Passed = false
		result.Errors = append(result.Errors, errs...)
	}

	return result
}

func parseYamlStrictErrors(filePath, content string, err error) []ValidationError {
	msg := err.Error()
	lines := strings.Split(msg, "\n")
	var out []ValidationError

	appendLine := func(line int, message string) {
		out = append(out, ValidationError{
			File:    filePath,
			Line:    line,
			Column:  0,
			Message: message,
		})
	}

	reLine := regexp.MustCompile(`line (\d+):\s*(.*)`)
	reUnknownField := regexp.MustCompile(`field ([^ ]+) not found in type`)

	if len(lines) > 0 && strings.Contains(lines[0], "unmarshal errors:") {
		for _, l := range lines[1:] {
			l = strings.TrimSpace(l)
			if l == "" {
				continue
			}
			m := reLine.FindStringSubmatch(l)
			if len(m) < 3 {
				appendLine(0, fmt.Sprintf("YAML error: %s", l))
				continue
			}
			lineNum, _ := strconv.Atoi(m[1])
			detail := m[2]
			if uf := reUnknownField.FindStringSubmatch(detail); len(uf) >= 2 {
				field := strings.TrimSpace(uf[1])
				hint := hintForUnknownField(field, content)
				if hint != "" {
					appendLine(lineNum, fmt.Sprintf("unsupported field '%s': %s", field, hint))
				} else {
					appendLine(lineNum, fmt.Sprintf("unsupported field '%s'", field))
				}
				continue
			}
			appendLine(lineNum, fmt.Sprintf("YAML error: %s", detail))
		}
		if len(out) > 0 {
			return out
		}
	}

	if m := reLine.FindStringSubmatch(msg); len(m) >= 3 {
		lineNum, _ := strconv.Atoi(m[1])
		detail := m[2]
		if uf := reUnknownField.FindStringSubmatch(detail); len(uf) >= 2 {
			field := strings.TrimSpace(uf[1])
			hint := hintForUnknownField(field, content)
			if hint != "" {
				appendLine(lineNum, fmt.Sprintf("unsupported field '%s': %s", field, hint))
				return out
			}
			appendLine(lineNum, fmt.Sprintf("unsupported field '%s'", field))
			return out
		}
		appendLine(lineNum, fmt.Sprintf("YAML error: %s", detail))
		return out
	}

	lineNum, _ := extractYamlErrorPosition(msg)
	if uf := reUnknownField.FindStringSubmatch(msg); len(uf) >= 2 {
		field := strings.TrimSpace(uf[1])
		hint := hintForUnknownField(field, content)
		if hint != "" {
			appendLine(lineNum, fmt.Sprintf("unsupported field '%s': %s", field, hint))
			return out
		}
		appendLine(lineNum, fmt.Sprintf("unsupported field '%s'", field))
		return out
	}

	appendLine(lineNum, fmt.Sprintf("YAML error: %v", err))
	return out
}

func hintForUnknownField(field, content string) string {
	lowerField := strings.ToLower(strings.TrimSpace(field))
	if lowerField == "" {
		return ""
	}

	nucleiKeywords := map[string]struct{}{
		"requests":            {},
		"http":                {},
		"tcp":                 {},
		"dns":                 {},
		"ssl":                 {},
		"variables":           {},
		"matchers":            {},
		"matchers-condition":  {},
		"extractors":          {},
		"payloads":            {},
		"attack":              {},
		"stop-at-first-match": {},
		"flow":                {},
		"metadata":            {},
	}

	if _, ok := nucleiKeywords[lowerField]; ok || LooksLikeNucleiTemplate(content) {
		switch lowerField {
		case "requests", "http", "tcp", "dns":
			return "looks like nuclei template structure; afrog expects 'rules' + 'expression'"
		case "matchers", "matchers-condition", "extractors":
			return "looks like nuclei matchers/extractors; afrog uses CEL 'expression' and optional 'extractors'"
		default:
			return "looks like nuclei syntax; rewrite with afrog fields"
		}
	}

	if strings.Contains(lowerField, "matcher") || strings.Contains(lowerField, "extractor") {
		return "afrog doesn't support this key; use 'expression' and/or 'extractors'"
	}

	return "afrog doesn't support this key"
}

// LooksLikeNucleiTemplate 判断一段内容是否是 nuclei 模板语法。
// 导出供 nuclei → afrog 转换入口复用，避免两套识别规则漂移。
func LooksLikeNucleiTemplate(content string) bool {
	re := regexp.MustCompile(`(?m)^\s*(requests|http|tcp|dns)\s*:\s*$`)
	if re.MatchString(content) {
		return true
	}
	return regexp.MustCompile(`(?m)^\s*matchers(-condition)?\s*:\s*$`).MatchString(content)
}

// extractYamlErrorPosition 从YAML错误信息中提取行号和列号
func extractYamlErrorPosition(errMsg string) (int, int) {
	// 匹配 "line X: ..." 或 "yaml: line X: ..."
	lineRegex := regexp.MustCompile(`line (\d+)`)
	matches := lineRegex.FindStringSubmatch(errMsg)
	if len(matches) >= 2 {
		if line, err := strconv.Atoi(matches[1]); err == nil {
			return line, 0
		}
	}
	return 0, 0
}

// validatePocStructure 验证POC结构
func validatePocStructure(pocData *poc.Poc, filePath string) []ValidationError {
	var errors []ValidationError

	// 必填字段检查
	if pocData.Id == "" {
		errors = append(errors, ValidationError{
			File:    filePath,
			Message: "missing required field: id",
		})
	}

	if pocData.Info.Name == "" {
		errors = append(errors, ValidationError{
			File:    filePath,
			Message: "missing required field: info.name",
		})
	}

	if pocData.Info.Author == "" {
		errors = append(errors, ValidationError{
			File:    filePath,
			Message: "missing required field: info.author",
		})
	}

	// 严重等级验证
	validSeverities := []string{"info", "low", "medium", "high", "critical"}
	if pocData.Info.Severity != "" {
		found := false
		for _, severity := range validSeverities {
			if strings.EqualFold(pocData.Info.Severity, severity) {
				found = true
				break
			}
		}
		if !found {
			errors = append(errors, ValidationError{
				File: filePath,
				Message: fmt.Sprintf("invalid severity '%s', must be one of: %s",
					pocData.Info.Severity, strings.Join(validSeverities, ", ")),
			})
		}
	}

	// 传输协议验证
	if pocData.Transport != "" {
		validTransports := []string{"http", "https", "tcp", "udp", "ssl"}
		found := false
		for _, transport := range validTransports {
			if pocData.Transport == transport {
				found = true
				break
			}
		}
		if !found {
			errors = append(errors, ValidationError{
				File: filePath,
				Message: fmt.Sprintf("invalid transport '%s', must be one of: %s",
					pocData.Transport, strings.Join(validTransports, ", ")),
			})
		}
	}

	if len(pocData.Info.Requires) > 0 {
		mode := strings.ToLower(strings.TrimSpace(pocData.Info.RequiresMode))
		if mode != "" && mode != "strict" && mode != "opportunistic" {
			errors = append(errors, ValidationError{
				File: filePath,
				Message: fmt.Sprintf("invalid requires-mode '%s', must be one of: strict, opportunistic",
					pocData.Info.RequiresMode),
			})
		}
	}

	return errors
}

var (
	celParseEnvOnce sync.Once
	celParseEnv     *cel.Env
	celParseEnvErr  error
)

func getCelParseEnv() (*cel.Env, error) {
	celParseEnvOnce.Do(func() {
		celParseEnv, celParseEnvErr = cel.NewEnv()
	})
	return celParseEnv, celParseEnvErr
}

// validCelFunctions 与 pkg/runner/celcompile.go、pkg/runner/cel.go 和 CEL 标准库保持同步。
var validCelFunctions = map[string]bool{
	// CEL 内置函数与宏
	"bytes": true, "string": true, "int": true, "uint": true, "double": true, "bool": true, "type": true, "dyn": true,
	"size": true, "has": true, "all": true, "exists": true, "exists_one": true, "map": true, "filter": true,
	"contains": true, "startsWith": true, "endsWith": true, "matches": true,
	"duration": true, "timestamp": true,
	"getDate": true, "getDayOfMonth": true, "getDayOfWeek": true, "getDayOfYear": true,
	"getFullYear": true, "getHours": true, "getMilliseconds": true, "getMinutes": true,
	"getMonth": true, "getSeconds": true,

	// afrog 扩展函数 (pkg/runner/celcompile.go)
	"icontains": true, "substr": true, "replaceAll": true, "printable": true,
	"toUintString": true, "toUpper": true, "toLower": true, "toUtf8": true, "toBytes": true, "trim": true,
	"bcontains": true, "ibcontains": true, "bstartsWith": true,
	"md5": true, "sha1": true, "sha256": true, "sha512": true,
	"hex": true, "pkcs7Pad": true, "zeroPad": true,
	"base64": true, "base64Decode": true, "urlencode": true, "urldecode": true,
	"faviconHash": true, "hexdecode": true,
	"randomInt": true, "randomLowercase": true,
	"jspDelete": true, "phpDelete": true, "aspxDelete": true, "aspDelete": true,
	"submatch": true, "submatchall": true, "bsubmatch": true, "bsubmatchall": true,
	"bmatches": true, "bcount": true, "rmatches": true, "rcount": true,
	"wait": true, "jndi": true, "sleep": true,
	"year": true, "shortyear": true, "month": true, "day": true,
	"timestamp_second": true, "timestamp_milli": true,
	"versionCompare": true, "ysoserial": true,
	"aesCBC": true, "aesECB": true, "aesECBNoPad": true,
	"repeat": true, "decimal": true, "length": true,

	// afrog 运行期 OOB/反连扩展函数 (pkg/runner/cel.go)
	"oobCheck": true, "oobCheckToken": true, "oobEvidence": true,
	"newReverse": true, "newOOB": true,
}

var celOperators = map[string]bool{
	"_&&_": true, "_||_": true,
	"_==_": true, "_!=_": true,
	"_<_": true, "_<=_": true, "_>_": true, "_>=_": true,
	"_+_": true, "_-_": true, "_*_": true, "_/_": true, "_%_": true,
	"!_": true, "-_": true,
	"_[_]": true, "_?_:_": true,
	"@in": true, "_in_": true, "in": true,
}

var builtinTemplateVars = map[string]bool{
	"oob":           true,
	"oob_dns":       true,
	"oob_http":      true,
	"oob_filter":    true,
	"Host":          true,
	"host":          true,
	"Port":          true,
	"port":          true,
	"Hostname":      true,
	"hostname":      true,
	"rboundary":     true,
	"rfilename":     true,
	"rbody":         true,
	"template_id":   true,
	"target":        true,
	"fulltarget":    true,
	"request":       true,
	"response":      true,
	"response_text": true,
}

var (
	reLeadingFuncCall = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	rePlaceholderVar  = regexp.MustCompile(`\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*\}\}`)
	reJSExportKey     = regexp.MustCompile(`ExportAs\s*\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']`)
)

// validateExpressions 验证表达式
func validateExpressions(pocData *poc.Poc, filePath, content string) []ValidationError {
	var errs []ValidationError

	allRules := make(map[string]bool, len(pocData.Rules))
	for _, rule := range pocData.Rules {
		allRules[rule.Key] = true
	}

	// 验证 set 中的 CEL 表达式
	errs = append(errs, validateMapSliceExpressions(pocData.Set, filePath, content, "set")...)

	// 验证主表达式
	if pocData.Expression != "" {
		if e := validateSingleExpression(pocData.Expression, filePath, content, "main expression", allRules, true); len(e) > 0 {
			errs = append(errs, e...)
		}
	}

	// 验证规则表达式
	priorRules := make(map[string]bool, len(pocData.Rules))
	for _, rule := range pocData.Rules {
		if rule.Value.Expression != "" {
			if e := validateSingleExpression(rule.Value.Expression, filePath, content, fmt.Sprintf("rule '%s' expression", rule.Key), priorRules, false); len(e) > 0 {
				errs = append(errs, e...)
			}
		}

		// 验证多个表达式
		for i, expr := range rule.Value.Expressions {
			if e := validateSingleExpression(expr, filePath, content, fmt.Sprintf("rule '%s' expression[%d]", rule.Key, i), priorRules, false); len(e) > 0 {
				errs = append(errs, e...)
			}
		}

		// 验证 rule output 中的 CEL 表达式
		errs = append(errs, validateMapSliceExpressions(rule.Value.Output, filePath, content, fmt.Sprintf("rule '%s' output", rule.Key))...)

		// 验证 rule extractors 中的 CEL 表达式
		errs = append(errs, validateExtractorExpressions(rule.Value.Extractors, filePath, content, fmt.Sprintf("rule '%s' extractors", rule.Key), priorRules)...)

		priorRules[rule.Key] = true
	}

	// 验证顶层 extractors 中的 CEL 表达式
	errs = append(errs, validateExtractorExpressions(pocData.Extractors, filePath, content, "extractors", allRules)...)

	return errs
}

func validateMapSliceExpressions(items yaml.MapSlice, filePath, content, scope string) []ValidationError {
	var errs []ValidationError
	env, envErr := getCelParseEnv()
	if envErr != nil {
		return errs
	}

	for _, item := range items {
		key, ok := item.Key.(string)
		if !ok {
			continue
		}
		expr, ok := item.Value.(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(expr)
		if trimmed == "" {
			continue
		}

		lineNum := findTextLineNumber(content, key+":")
		ast, iss := env.Parse(trimmed)
		if iss != nil && iss.Err() != nil {
			// set/output 在运行期允许回落为字面量字符串；只有以已知 CEL 函数调用开头时才判定为 CEL 语法错误。
			if startsWithValidFuncCall(trimmed) {
				errs = append(errs, ValidationError{
					File:    filePath,
					Line:    lineNum,
					Message: fmt.Sprintf("%s '%s' CEL syntax error: %v", scope, key, iss.Err()),
				})
			}
			continue
		}

		if ast != nil {
			if err := validateASTFunctionCalls(ast.Expr(), nil, false); err != nil {
				errs = append(errs, ValidationError{
					File:    filePath,
					Line:    lineNum,
					Message: fmt.Sprintf("%s '%s' error: %v", scope, key, err),
				})
			}
		}
	}

	return errs
}

func validateExtractorExpressions(extractors []poc.Extractors, filePath, content, scope string, definedRules map[string]bool) []ValidationError {
	var errs []ValidationError
	for i, ext := range extractors {
		if len(ext.Extractor) > 0 {
			if !strings.EqualFold(strings.TrimSpace(ext.Type), "word") {
				errs = append(errs, validateMapSliceExpressions(ext.Extractor, filePath, content, fmt.Sprintf("%s[%d]", scope, i))...)
			}
			continue
		}
		if strings.EqualFold(strings.TrimSpace(ext.Type), "cel") && strings.TrimSpace(ext.Value) != "" {
			ctx := fmt.Sprintf("%s[%d]", scope, i)
			if ext.Name != "" {
				ctx = fmt.Sprintf("%s '%s'", scope, ext.Name)
			}
			errs = append(errs, validateSingleExpression(ext.Value, filePath, content, ctx, definedRules, false)...)
		}
	}
	return errs
}

func startsWithValidFuncCall(expr string) bool {
	m := reLeadingFuncCall.FindStringSubmatch(strings.TrimSpace(expr))
	if len(m) < 2 {
		return false
	}
	return validCelFunctions[m[1]]
}

// validateSingleExpression 验证单个表达式
func validateSingleExpression(expression, filePath, content, context string, definedRules map[string]bool, isMainExpr bool) []ValidationError {
	var errs []ValidationError

	// 移除多余空格
	expr := strings.TrimSpace(expression)
	if expr == "" {
		return errs
	}

	// 获取表达式在文件中的行号
	lineNum := findExpressionLineNumber(content, expression)

	// 使用 CEL 解析器校验语法并获取 AST
	var ast *cel.Ast
	if env, envErr := getCelParseEnv(); envErr == nil {
		parsed, iss := env.Parse(expr)
		if iss != nil && iss.Err() != nil {
			errs = append(errs, ValidationError{
				File:    filePath,
				Line:    lineNum,
				Message: fmt.Sprintf("%s CEL syntax error: %v", context, iss.Err()),
			})
			return errs
		}
		ast = parsed
	}

	// 验证逻辑操作符前后是否有操作数
	if err := validateLogicalOperators(expr); err != nil {
		errs = append(errs, ValidationError{
			File:    filePath,
			Line:    lineNum,
			Message: fmt.Sprintf("%s error: %v", context, err),
		})
	}

	// 验证response.status使用
	if err := validateResponseStatus(expr); err != nil {
		errs = append(errs, ValidationError{
			File:    filePath,
			Line:    lineNum,
			Message: fmt.Sprintf("%s error: %v", context, err),
		})
	}

	// 验证函数调用与规则引用
	if ast != nil {
		if err := validateASTFunctionCalls(ast.Expr(), definedRules, isMainExpr); err != nil {
			errs = append(errs, ValidationError{
				File:    filePath,
				Line:    lineNum,
				Message: fmt.Sprintf("%s error: %v", context, err),
			})
		}
		if err := validateASTResponseProperties(ast.Expr()); err != nil {
			errs = append(errs, ValidationError{
				File:    filePath,
				Line:    lineNum,
				Message: fmt.Sprintf("%s error: %v", context, err),
			})
		}
	} else {
		if err := validateFunctionCalls(expr, definedRules, isMainExpr); err != nil {
			errs = append(errs, ValidationError{
				File:    filePath,
				Line:    lineNum,
				Message: fmt.Sprintf("%s error: %v", context, err),
			})
		}
		if err := validateResponseProperties(expr); err != nil {
			errs = append(errs, ValidationError{
				File:    filePath,
				Line:    lineNum,
				Message: fmt.Sprintf("%s error: %v", context, err),
			})
		}
	}

	return errs
}

func validateASTFunctionCalls(e *exprpb.Expr, definedRules map[string]bool, isMainExpr bool) error {
	if e == nil {
		return nil
	}

	switch ek := e.ExprKind.(type) {
	case *exprpb.Expr_CallExpr:
		call := ek.CallExpr
		fn := call.Function
		if !celOperators[fn] {
			isKnownFunc := validCelFunctions[fn]
			isDefinedRule := call.Target == nil && definedRules != nil && definedRules[fn]
			if !isKnownFunc && !isDefinedRule {
				if isMainExpr && call.Target == nil && len(call.Args) == 0 {
					return fmt.Errorf("undefined rule '%s'", fn)
				}
				return fmt.Errorf("unknown function '%s'", fn)
			}
		}
		if call.Target != nil {
			if err := validateASTFunctionCalls(call.Target, definedRules, isMainExpr); err != nil {
				return err
			}
		}
		for _, arg := range call.Args {
			if err := validateASTFunctionCalls(arg, definedRules, isMainExpr); err != nil {
				return err
			}
		}
	case *exprpb.Expr_SelectExpr:
		if ek.SelectExpr.Operand != nil {
			return validateASTFunctionCalls(ek.SelectExpr.Operand, definedRules, isMainExpr)
		}
	case *exprpb.Expr_ListExpr:
		for _, el := range ek.ListExpr.Elements {
			if err := validateASTFunctionCalls(el, definedRules, isMainExpr); err != nil {
				return err
			}
		}
	case *exprpb.Expr_StructExpr:
		for _, ent := range ek.StructExpr.Entries {
			if mk, ok := ent.KeyKind.(*exprpb.Expr_CreateStruct_Entry_MapKey); ok {
				if err := validateASTFunctionCalls(mk.MapKey, definedRules, isMainExpr); err != nil {
					return err
				}
			}
			if err := validateASTFunctionCalls(ent.Value, definedRules, isMainExpr); err != nil {
				return err
			}
		}
	case *exprpb.Expr_ComprehensionExpr:
		comp := ek.ComprehensionExpr
		for _, sub := range []*exprpb.Expr{comp.IterRange, comp.AccuInit, comp.LoopCondition, comp.LoopStep, comp.Result} {
			if err := validateASTFunctionCalls(sub, definedRules, isMainExpr); err != nil {
				return err
			}
		}
	}

	return nil
}

func validateASTResponseProperties(e *exprpb.Expr) error {
	if e == nil {
		return nil
	}

	switch ek := e.ExprKind.(type) {
	case *exprpb.Expr_SelectExpr:
		sel := ek.SelectExpr
		if sel.Operand != nil {
			if id := sel.Operand.GetIdentExpr(); id != nil && id.Name == "response" {
				if err := checkResponseProperty(sel.Field); err != nil {
					return err
				}
			}
			return validateASTResponseProperties(sel.Operand)
		}
	case *exprpb.Expr_CallExpr:
		call := ek.CallExpr
		if call.Target != nil {
			if err := validateASTResponseProperties(call.Target); err != nil {
				return err
			}
		}
		for _, arg := range call.Args {
			if err := validateASTResponseProperties(arg); err != nil {
				return err
			}
		}
	case *exprpb.Expr_ListExpr:
		for _, el := range ek.ListExpr.Elements {
			if err := validateASTResponseProperties(el); err != nil {
				return err
			}
		}
	case *exprpb.Expr_StructExpr:
		for _, ent := range ek.StructExpr.Entries {
			if mk, ok := ent.KeyKind.(*exprpb.Expr_CreateStruct_Entry_MapKey); ok {
				if err := validateASTResponseProperties(mk.MapKey); err != nil {
					return err
				}
			}
			if err := validateASTResponseProperties(ent.Value); err != nil {
				return err
			}
		}
	case *exprpb.Expr_ComprehensionExpr:
		comp := ek.ComprehensionExpr
		for _, sub := range []*exprpb.Expr{comp.IterRange, comp.AccuInit, comp.LoopCondition, comp.LoopStep, comp.Result} {
			if err := validateASTResponseProperties(sub); err != nil {
				return err
			}
		}
	}

	return nil
}

func checkResponseProperty(property string) error {
	validProperties := []string{
		"status", "body", "headers", "header", "content_type",
		"raw", "raw_header", "cert", "latency", "url", "conn",
	}
	for _, validProp := range validProperties {
		if property == validProp {
			return nil
		}
	}
	return fmt.Errorf("invalid response property '%s', valid properties are: %s",
		property, strings.Join(validProperties, ", "))
}

func findTextLineNumber(content, needle string) int {
	if needle == "" {
		return 0
	}
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if strings.Contains(line, needle) {
			return i + 1
		}
	}
	return 0
}

func isBruteControlKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "mode", "commit", "continue":
		return true
	}
	return false
}

func celSafeIdent(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "_"
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			b = append(b, c)
		} else {
			b = append(b, '_')
		}
	}
	if len(b) == 0 {
		return "_"
	}
	if b[0] >= '0' && b[0] <= '9' {
		b = append([]byte{'_'}, b...)
	}
	return string(b)
}

func addExtractorVars(vars map[string]bool, extractors []poc.Extractors) {
	for _, ext := range extractors {
		if name := strings.TrimSpace(ext.Name); name != "" {
			vars[name] = true
		}
		for _, item := range ext.Extractor {
			if k, ok := item.Key.(string); ok && strings.TrimSpace(k) != "" {
				vars[k] = true
			}
		}
	}
}

// validatePlaceholders 验证规则请求中的 {{var}} 占位符是否已在 Set、Payloads、Brute、Output、Extractors 或内置运行期变量中定义。
func validatePlaceholders(pocData *poc.Poc, filePath, content string) []ValidationError {
	var errs []ValidationError

	definedVars := make(map[string]bool, len(builtinTemplateVars)+len(pocData.Set)+len(pocData.Payloads.Payloads))
	for k := range builtinTemplateVars {
		definedVars[k] = true
	}
	for _, item := range pocData.Set {
		if k, ok := item.Key.(string); ok && strings.TrimSpace(k) != "" {
			definedVars[k] = true
		}
	}
	for _, item := range pocData.Payloads.Payloads {
		if k, ok := item.Key.(string); ok && strings.TrimSpace(k) != "" {
			definedVars[k] = true
		}
	}
	addExtractorVars(definedVars, pocData.Extractors)

	for _, rm := range pocData.Rules {
		rule := rm.Value
		ruleVars := make(map[string]bool, len(definedVars)+len(rule.Brute))
		for k := range definedVars {
			ruleVars[k] = true
		}
		for _, item := range rule.Brute {
			if k, ok := item.Key.(string); ok && strings.TrimSpace(k) != "" && !isBruteControlKey(k) {
				ruleVars[k] = true
			}
		}
		for _, st := range rule.Request.Steps {
			if st.Read != nil {
				if saveAs := strings.TrimSpace(st.Read.SaveAs); saveAs != "" {
					ruleVars[saveAs] = true
					ruleVars[celSafeIdent(saveAs)] = true
				}
			}
		}

		reqFields := make([]string, 0, 8+len(rule.Request.Headers)+len(rule.Request.Args)+len(rule.Request.Steps))
		reqFields = append(reqFields,
			rule.Request.Path,
			rule.Request.Host,
			rule.Request.Body,
			rule.Request.Raw,
			rule.Request.Data,
		)
		for _, hv := range rule.Request.Headers {
			reqFields = append(reqFields, hv)
		}
		for _, item := range rule.Request.Args {
			if s, ok := item.Value.(string); ok {
				reqFields = append(reqFields, s)
			}
		}
		for _, st := range rule.Request.Steps {
			if st.Write != nil {
				reqFields = append(reqFields, st.Write.Data)
			}
		}

		reported := make(map[string]bool)
		for _, field := range reqFields {
			if !strings.Contains(field, "{{") {
				continue
			}
			for _, m := range rePlaceholderVar.FindAllStringSubmatch(field, -1) {
				if len(m) < 2 {
					continue
				}
				rawName := m[1]
				rootName := rawName
				if dot := strings.IndexByte(rootName, '.'); dot >= 0 {
					rootName = rootName[:dot]
				}
				if ruleVars[rootName] || reported[rawName] {
					continue
				}
				reported[rawName] = true
				lineNum := findTextLineNumber(content, m[0])
				errs = append(errs, ValidationError{
					File:    filePath,
					Line:    lineNum,
					Message: fmt.Sprintf("rule '%s' uses undefined placeholder variable '{{%s}}'", rm.Key, rawName),
				})
			}
		}

		// 将当前规则产出的变量加入到后续规则可见集合
		for _, item := range rule.Brute {
			if k, ok := item.Key.(string); ok && strings.TrimSpace(k) != "" && !isBruteControlKey(k) {
				definedVars[k] = true
			}
		}
		for _, item := range rule.Output {
			if k, ok := item.Key.(string); ok && strings.TrimSpace(k) != "" {
				definedVars[k] = true
			}
		}
		addExtractorVars(definedVars, rule.Extractors)
		for _, st := range rule.Request.Steps {
			if st.Read != nil {
				if saveAs := strings.TrimSpace(st.Read.SaveAs); saveAs != "" {
					definedVars[saveAs] = true
					definedVars[celSafeIdent(saveAs)] = true
				}
			}
		}
		if strings.EqualFold(strings.TrimSpace(rule.Request.Type), poc.JS_Type) && rule.Request.Code != "" {
			for _, m := range reJSExportKey.FindAllStringSubmatch(rule.Request.Code, -1) {
				if len(m) >= 2 {
					definedVars[m[1]] = true
				}
			}
		}
	}

	return errs
}

// findExpressionLineNumber 查找表达式在文件中的行号
func findExpressionLineNumber(content, expression string) int {
	lines := strings.Split(content, "\n")
	cleanExpr := strings.TrimSpace(expression)

	for i, line := range lines {
		if strings.Contains(line, "expression:") && strings.Contains(line, cleanExpr) {
			return i + 1
		}
		// 处理多行表达式
		if strings.Contains(line, "expression:") {
			// 检查后续几行
			for j := i + 1; j < len(lines) && j < i+5; j++ {
				if strings.Contains(lines[j], cleanExpr) {
					return j + 1
				}
			}
		}
	}
	return 0
}

// validateLogicalOperators 验证逻辑操作符
func validateLogicalOperators(expr string) error {
	// 检查 && 和 || 操作符前后是否有操作数
	logicalOps := []string{"&&", "||"}

	for _, op := range logicalOps {
		if strings.Contains(expr, op) {
			parts := strings.Split(expr, op)
			for _, part := range parts {
				trimmed := strings.TrimSpace(part)
				if trimmed == "" {
					return fmt.Errorf("逻辑操作符 '%s' 前后缺少操作数", op)
				}
				// 检查是否只是括号
				if trimmed == "(" || trimmed == ")" {
					return fmt.Errorf("逻辑操作符 '%s' 附近语法错误", op)
				}
			}
		}
	}

	return nil
}

// validateResponseStatus 验证response.status使用
func validateResponseStatus(expr string) error {
	// 检查response.status的使用
	statusPattern := regexp.MustCompile(`response\.status\s*([=!<>]+)\s*(\d+)`)
	matches := statusPattern.FindAllStringSubmatch(expr, -1)

	for _, match := range matches {
		if len(match) >= 3 {
			operator := strings.TrimSpace(match[1])
			statusCode := strings.TrimSpace(match[2])

			// 验证操作符
			validOps := []string{"==", "!=", ">", "<", ">=", "<="}
			found := false
			for _, op := range validOps {
				if operator == op {
					found = true
					break
				}
			}
			if !found {
				return fmt.Errorf("invalid operator '%s' for response.status", operator)
			}

			// 验证状态码范围
			if len(statusCode) != 3 {
				return fmt.Errorf("invalid HTTP status code '%s', must be 3 digits", statusCode)
			}
		}
	}

	return nil
}

// validateFunctionCalls 验证函数调用
func validateFunctionCalls(expr string, definedRules map[string]bool, isMainExpr bool) error {
	// 先移除字符串字面量，避免误判字符串内容为函数调用
	cleanExpr := removeStringLiterals(expr)

	// 检查函数调用格式
	funcPattern := regexp.MustCompile(`(\w+)\s*\(`)
	matches := funcPattern.FindAllStringSubmatch(cleanExpr, -1)

	for _, match := range matches {
		if len(match) >= 2 {
			funcName := match[1]

			if validCelFunctions[funcName] {
				continue
			}

			if definedRules != nil && definedRules[funcName] {
				continue
			}

			if isMainExpr {
				return fmt.Errorf("undefined rule or unknown function '%s'", funcName)
			}
			return fmt.Errorf("unknown function '%s'", funcName)
		}
	}

	return nil
}

// 新增验证函数
func validateResponseProperties(expr string) error {
	// 先移除字符串字面量，避免误判字符串内容为response属性
	cleanExpr := removeStringLiterals(expr)

	// 检查response对象的属性使用
	responsePattern := regexp.MustCompile(`response\.(\w+)`)
	matches := responsePattern.FindAllStringSubmatch(cleanExpr, -1)

	for _, match := range matches {
		if len(match) >= 2 {
			if err := checkResponseProperty(match[1]); err != nil {
				return err
			}
		}
	}

	return nil
}

// removeStringLiterals 移除表达式中的字符串字面量
func removeStringLiterals(expr string) string {
	// 移除单引号字符串
	singleQuotePattern := regexp.MustCompile(`'[^']*'`)
	expr = singleQuotePattern.ReplaceAllString(expr, "''")

	// 移除双引号字符串
	doubleQuotePattern := regexp.MustCompile(`"[^"]*"`)
	expr = doubleQuotePattern.ReplaceAllString(expr, `""`)

	// 移除字节字符串 b'...' 和 b"..."
	byteStringPattern := regexp.MustCompile(`b'[^']*'|b"[^"]*"`)
	expr = byteStringPattern.ReplaceAllString(expr, "b''")

	return expr
}

func ValidateSinglePocFile(filePath string) error {
	result := validateSinglePocFile(filePath)
	if result.Passed {
		return nil
	}
	var b strings.Builder
	b.WriteString(fmt.Sprintf("❌ %s: validation failed\n", filePath))
	for _, err := range result.Errors {
		b.WriteString("   ")
		b.WriteString(err.Error())
		b.WriteString("\n")
	}
	return errors.New(strings.TrimSpace(b.String()))
}
