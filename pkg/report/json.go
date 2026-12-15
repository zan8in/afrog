package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zan8in/afrog/v3/pkg/result"
	"github.com/zan8in/afrog/v3/pkg/utils"
	fileutil "github.com/zan8in/pins/file"
	timeutil "github.com/zan8in/pins/time"
	"gopkg.in/yaml.v2"
)

type JsonReport struct {
	sync.RWMutex
	Result     *result.Result
	of         *os.File
	ReportFile string
	JsonAll    bool
	// autoName 表示 ReportFile 是自动生成的时间戳名（而非 -json 指定）。
	// 自动名需要在首次写入时用 O_EXCL 抢占，避免同秒内多个进程算出同一个名字。
	autoName bool
}

type JsonResult struct {
	IsVul      bool           `json:"isvul,omitempty"`
	Target     string         `json:"target"`
	FullTarget string         `json:"fulltarget,omitempty"`
	PocInfo    JsonPocInfo    `json:"pocinfo,omitempty"`
	PocResult  []JsonReqResp  `json:"pocresult,omitempty"`
	Extractor  map[string]any `json:"extractor,omitempty"`
}

type JsonPocInfo struct {
	Id              string   `json:"id,omitempty"`
	InfoName        string   `json:"infoname,omitempty"`
	InfoAuthor      string   `json:"infoauthor,omitempty"`
	InfoSeverity    string   `json:"infoseg,omitempty"`
	InfoDescription string   `json:"infodescription,omitempty"`
	InfoReference   []string `json:"inforeference,omitempty"`
}

type JsonReqResp struct {
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
}

func extractorToMap(extractor yaml.MapSlice) map[string]any {
	if len(extractor) == 0 {
		return nil
	}
	out := make(map[string]any, len(extractor))
	for _, it := range extractor {
		k, ok := it.Key.(string)
		if !ok || strings.TrimSpace(k) == "" {
			k = fmt.Sprint(it.Key)
		}
		out[k] = it.Value
	}
	return out
}

func NewJsonReport(json, JsonAll string) (*JsonReport, error) {
	jr := &JsonReport{
		Result: &result.Result{},
	}

	fileName := ""

	if len(json) > 0 {
		fileName = json
	}

	if len(JsonAll) > 0 {
		fileName = JsonAll
		jr.JsonAll = true
	}

	if err := jr.checkJson(fileName); err != nil {
		return nil, err
	}

	return jr, nil
}

func (report *JsonReport) checkJson(fileName string) error {
	if len(fileName) == 0 {
		if !fileutil.FolderExists(OutputDirectory) {
			fileutil.CreateFolder(OutputDirectory)
		}
		if err := probeWritableDir(OutputDirectory); err != nil {
			return err
		}
		// 这里只记下候选名，真正的文件名留到首次写入时抢占：默认名是秒级时间戳，
		// 同一秒内多个进程会算出同一个候选名，必须用 O_EXCL 决出唯一赢家。
		report.ReportFile = filepath.Join(OutputDirectory, timeutil.Format(timeutil.Format_1)+".json")
		report.autoName = true
		return nil
	}

	suffix := path.Ext(fileName)
	if suffix != ".json" {
		return fmt.Errorf("please change the file extension of the output to .json. Unable to create output file")
	}

	_, err := os.Stat(fileName)
	if os.IsNotExist(err) {
		file, err := os.Create(fileName)
		if err != nil {
			return fmt.Errorf("unable to create output file: %v", err)
		}
		file.Close()
		time.Sleep(100 * time.Millisecond)

		report.ReportFile = fileName

		// 这里只是探测目录可写，文件本身留给后续 Append 创建。清理失败（并发下
		// 可能已被别的进程删掉）不该让整个扫描退出，所以忽略错误。
		_ = os.Remove(fileName)

		return nil
	}

	report.ReportFile = fileName

	return nil
}

func (jr *JsonReport) SetResult(result *result.Result) {
	jr.Lock()
	defer jr.Unlock()

	jr.Result = result
}

func (jr *JsonReport) Append() error {
	jr.Lock()
	defer jr.Unlock()

	var err error
	var isFirst bool
	if jr.of == nil {
		if jr.autoName {
			name, rerr := reserveReportName(jr.ReportFile)
			if rerr != nil {
				return rerr
			}
			jr.ReportFile = name
		}

		jr.of, err = os.OpenFile(jr.ReportFile, os.O_WRONLY|os.O_TRUNC|os.O_CREATE, 0666)
		if err != nil {
			return err
		}

		header := "["

		wbuf := bufio.NewWriterSize(jr.of, len(header))
		wbuf.WriteString(header)
		wbuf.Flush()

		isFirst = true
	}

	jresult := jr.JsonContent()
	ja, err := json.Marshal(jresult)
	if err != nil {
		return err
	}

	var content string
	if isFirst {
		content = string(ja)
	} else {
		content = "," + string(ja)
	}

	wbuf := bufio.NewWriterSize(jr.of, len(content))
	wbuf.WriteString(content)
	wbuf.Flush()

	return nil
}

func (jr *JsonReport) JsonContent() *JsonResult {
	rst := jr.Result
	if rst == nil {
		return nil
	}

	jresult := JsonResult{
		IsVul:      rst.IsVul,
		Target:     rst.Target,
		FullTarget: rst.FullTarget,
		PocInfo: JsonPocInfo{
			Id:              rst.PocInfo.Id,
			InfoName:        rst.PocInfo.Info.Name,
			InfoAuthor:      rst.PocInfo.Info.Author,
			InfoSeverity:    rst.PocInfo.Info.Severity,
			InfoDescription: rst.PocInfo.Info.Description,
			InfoReference:   rst.PocInfo.Info.Reference,
		},
		PocResult: []JsonReqResp{},
	}
	if len(rst.Extractor) > 0 {
		jresult.Extractor = extractorToMap(rst.Extractor)
	}

	if len(rst.AllPocResult) > 0 && jr.JsonAll {
		for _, pocResult := range rst.AllPocResult {
			if pocResult == nil {
				continue
			}

			reqResp := JsonReqResp{}
			if pocResult.ResultRequest != nil {
				reqResp.Request = string(pocResult.ResultRequest.Raw)
			}
			if pocResult.ResultResponse != nil {
				reqResp.Response = utils.Str2UTF8(string(pocResult.ResultResponse.Raw))
			}
			jresult.PocResult = append(jresult.PocResult, reqResp)
		}
	}

	return &jresult
}

func (jr *JsonReport) AppendEndOfFile() error {

	// of, err := os.OpenFile(jr.ReportFile, os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0666)
	// if err != nil {
	// 	return err
	// }

	ending := "]"
	wbuf := bufio.NewWriterSize(jr.of, len(ending))
	wbuf.WriteString(ending)
	wbuf.Flush()

	// wbuf := bufio.NewWriterSize(of, len(ending))
	// wbuf.WriteString(ending)
	// wbuf.Flush()

	// ioutil.WriteFile(jr.ReportFile, []byte(ending), 0666)
	// if !fileutil.FileExists(jr.ReportFile) {
	// 	return nil
	// }

	// file, err := os.OpenFile(jr.ReportFile, os.O_RDWR, 0755)
	// if err != nil {
	// 	return err
	// }
	// defer file.Close()

	// reader := bufio.NewReader(file)

	// var content []byte
	// for {
	// 	line, _, err := reader.ReadLine()
	// 	if err != nil {
	// 		break
	// 	}
	// 	content = append(content, line...)
	// }

	// content = content[:len(content)-1]

	// content = append(content, []byte("]")...)

	// _, err = file.Seek(0, 0)
	// if err != nil {
	// 	return err
	// }
	// _, err = file.Write(content)
	// if err != nil {
	// 	return err
	// }

	return nil
}
