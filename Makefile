# 本地构建入口。
#
# 这里不再注入版本号，避免 dev 构建显示成 3.5.9-16-g74124eda-dirty 这类长串：
#   - 正式发布：GoReleaser 用 -X 注入 git tag（见 .goreleaser.yaml）；
#   - 本地构建：Go 1.24+ 的 VCS 版本戳记给出「上一个 tag + 1」的伪版本，
#     代码里（pkg/config/banner.go）把伪版本归一化成干净版本号，如 3.5.10；
#   - 无 .git（导出的源码包）：回落到 dev。
#
# 需要显式指定版本时可覆盖：make build VERSION=3.5.10

VERSION_LDFLAG := $(if $(VERSION),-X github.com/zan8in/afrog/v3/pkg/config.Version=$(VERSION))
# 官方 PoC 验签公钥（base64）。发布流水线通过 AFROG_POC_PUBKEY_B64 注入；
# 未设置时不注入，等价于 .goreleaser.yaml 里注入空串（开发态不启用官方验签）。
PUBKEY_LDFLAG := $(if $(AFROG_POC_PUBKEY_B64),-X github.com/zan8in/afrog/v3/pkg/pocsign.officialPublicKeyB64=$(AFROG_POC_PUBKEY_B64))
LDFLAGS := -s -w $(VERSION_LDFLAG) $(PUBKEY_LDFLAG)

.PHONY: build build-win7

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o afrog ./cmd/afrog

# legacy Windows 构建（Windows Server 2012 R2 / 8.1 / 7，即 NT 6.1~6.3）。
#
# 官方 Go 自 1.21 起把 Windows 最低支持版本提到 Windows 10 / Server 2016，1.25 之后
# 官方产物在 NT 6.3 上已无法启动（PE 头最低加载版本被锁到 NT 10.0，运行时又依赖
# Win10 才有的 ProcessPrng 等）。要覆盖这些老系统只能换用打过补丁的 SDK：
#   https://github.com/XTLS/go-win7 （1.27.x，支持 Server 2012 R2 + KB2919355）
# 产物功能与常规 windows-amd64 包一致，仅工具链不同，因此单独出一个包。
#
# 用法：make build-win7 [VERSION=3.5.10] [GO_WIN7_OUT=dist/afrog.exe]
GO_WIN7_TAG   ?= patched-1.27.5
GO_WIN7_CACHE ?= $(HOME)/.cache/afrog/go-win7
GO_WIN7_OUT   ?= afrog.exe

build-win7:
	@set -eu; \
	case "$$(uname -s)-$$(uname -m)" in \
	  Linux-x86_64)  sdk=linux-amd64;  want=066b2d4a478279c9fb7b8f4bb6ad006d948b24e3207b0483bc7f14df7827c66e ;; \
	  Darwin-arm64)  sdk=darwin-arm64; want=be38a4b4059c5f22122de6e7380b510fb4fd6288368265d28e31797cdc721cce ;; \
	  Darwin-x86_64) sdk=darwin-amd64; want=0fc5e9ba5ca5f60ab5fbd90796689c18806bc960fa828b927c844b4635bd89e8 ;; \
	  *) echo "build-win7: 暂不支持在 $$(uname -s)-$$(uname -m) 上构建" >&2; exit 1 ;; \
	esac; \
	root="$(GO_WIN7_CACHE)/$(GO_WIN7_TAG)/$$sdk"; \
	go_bin="$$(find "$$root" -type f -path '*/bin/go' 2>/dev/null | head -n 1)"; \
	if [ -z "$$go_bin" ]; then \
	  echo ">> 下载补丁 SDK $(GO_WIN7_TAG) ($$sdk)"; \
	  mkdir -p "$$root"; \
	  curl -fL --retry 3 -o "$$root/sdk.zip" \
	    "https://github.com/XTLS/go-win7/releases/download/$(GO_WIN7_TAG)/go-for-win7-$$sdk.zip"; \
	  printf '%s  %s\n' "$$want" "$$root/sdk.zip" | { command -v sha256sum >/dev/null 2>&1 && sha256sum -c - || shasum -a 256 -c -; }; \
	  unzip -q -o "$$root/sdk.zip" -d "$$root"; \
	  rm -f "$$root/sdk.zip"; \
	  go_bin="$$(find "$$root" -type f -path '*/bin/go' | head -n 1)"; \
	fi; \
	[ -n "$$go_bin" ] || { echo "build-win7: SDK 包中未找到 bin/go" >&2; exit 1; }; \
	chmod +x "$$go_bin"; \
	echo ">> 使用 $$("$$go_bin" version) 构建 windows/amd64"; \
	mkdir -p "$$(dirname "$(GO_WIN7_OUT)")"; \
	GOTOOLCHAIN=local CGO_ENABLED=0 GOOS=windows GOARCH=amd64 "$$go_bin" build \
	  -trimpath -pgo=auto -ldflags "$(LDFLAGS)" -o "$(GO_WIN7_OUT)" ./cmd/afrog; \
	echo ">> 产物: $(GO_WIN7_OUT)"
