package socket

import (
	"context"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"strings"
	"time"

	"github.com/go-gost/x/config"
)

// dispatchCommand keeps all runtime mutations ordered while allowing bounded
// concurrency for read-only diagnostics. Mutations share process-wide
// registries and configuration, so running them concurrently can corrupt the
// persisted config or interleave service lifecycle operations.
func (w *WebSocketReporter) dispatchCommand(cmd CommandMessage) {
	if cmd.Type == "TcpPing" {
		w.enqueueTCPPing(cmd)
		return
	}
	if isMutationCommand(cmd.Type) {
		select {
		case w.mutationQueue <- cmd:
		case <-w.ctx.Done():
			w.sendCommandFailure(cmd, "Agent is shutting down")
		default:
			w.sendCommandFailure(cmd, "运行时配置命令队列已满，请稍后重试")
		}
		return
	}

	select {
	case w.readCommandSem <- struct{}{}:
		go func() {
			defer func() { <-w.readCommandSem }()
			w.routeCommandSafely(w.ctx, cmd)
		}()
	case <-w.ctx.Done():
		w.sendCommandFailure(cmd, "Agent is shutting down")
	default:
		w.sendCommandFailure(cmd, "只读命令并发过多，请稍后重试")
	}
}

func (w *WebSocketReporter) runMutationCommands() {
	for {
		select {
		case <-w.ctx.Done():
			return
		case cmd := <-w.mutationQueue:
			w.routeCommandSafely(w.ctx, cmd)
		}
	}
}

func (w *WebSocketReporter) routeCommandSafely(ctx context.Context, cmd CommandMessage) {
	defer func() {
		if recovered := recover(); recovered != nil {
			fmt.Printf("❌ command panic type=%s request_id=%s panic=%v\n%s", cmd.Type, cmd.RequestId, recovered, debug.Stack())
			w.sendCommandFailure(cmd, fmt.Sprintf("命令处理异常: %v", recovered))
		}
	}()
	w.routeCommand(ctx, cmd)
}

func (w *WebSocketReporter) sendCommandFailure(cmd CommandMessage, message string) {
	resp := CommandResponse{
		Type:      commandResponseType(cmd.Type),
		Success:   false,
		Message:   message,
		RequestId: cmd.RequestId,
	}
	if resp.Type == "UnknownCommandResponse" {
		resp.ErrorCode = "unsupported_command"
	}
	w.sendResponse(resp)
}

func commandResponseType(commandType string) string {
	commandType = strings.TrimSpace(commandType)
	if commandType == "" {
		return "UnknownCommandResponse"
	}
	return commandType + "Response"
}

func isMutationCommand(commandType string) bool {
	// AGENT-005 核实结论:Tune* 刻意不在此列——TuneStart 是可持续 25 分钟的
	// 后台任务,若走串行变异队列会把所有服务变更排在其后;其串行化由
	// tuningOperation(TryLock 快速失败)承担,TuneCancel 经 tuningTasks 独立
	// 取消,不受运行中任务阻塞。
	switch strings.ToLower(strings.TrimSpace(commandType)) {
	case "addservice", "updateservice", "deleteservice", "pauseservice", "resumeservice",
		"addchains", "updatechains", "deletechains",
		"addlimiters", "updatelimiters", "deletelimiters",
		"addclimiters", "updateclimiters", "deleteclimiters",
		"setprotocol", "upgradeagent", "rollbackagent",
		"rotatesecret":
		return true
	default:
		return false
	}
}

// routeCommand 路由命令到对应的处理函数

// routeCommand 路由命令到对应的处理函数
func (w *WebSocketReporter) routeCommand(ctx context.Context, cmd CommandMessage) {
	if isMutationCommand(cmd.Type) {
		unlock := config.LockMutation()
		defer unlock()
		if w.ctx.Err() != nil {
			w.sendCommandFailure(cmd, "Agent is shutting down")
			return
		}
	}
	if _, errs := json.Marshal(cmd); errs != nil {
		fmt.Println("Error marshaling JSON:", errs)
		return
	}

	// 安全修复(SEC-006/CROSS-002):不得整包打印命令 JSON——RotateSecret 与
	// AddChains/UpdateChains 的 data 含明文密钥,会随 journald 落盘。
	// 只记录命令类型与 requestId;调试需要完整载荷时临时取消下面注释。
	fmt.Printf("🔔 收到命令: %s (requestId=%s)\n", cmd.Type, cmd.RequestId)
	var err error
	var response CommandResponse

	// 传递 requestId
	response.RequestId = cmd.RequestId

	switch cmd.Type {
	// Service 相关命令
	case "AddService":
		err = w.handleAddService(cmd.Data)
		response.Type = "AddServiceResponse"
	case "UpdateService":
		err = w.handleUpdateService(cmd.Data)
		response.Type = "UpdateServiceResponse"
	case "DeleteService":
		err = w.handleDeleteService(cmd.Data)
		response.Type = "DeleteServiceResponse"
	case "PauseService":
		err = w.handlePauseService(cmd.Data)
		response.Type = "PauseServiceResponse"
	case "ResumeService":
		err = w.handleResumeService(cmd.Data)
		response.Type = "ResumeServiceResponse"

	// Chain 相关命令
	case "AddChains":
		err = w.handleAddChain(cmd.Data)
		response.Type = "AddChainsResponse"
	case "UpdateChains":
		err = w.handleUpdateChain(cmd.Data)
		response.Type = "UpdateChainsResponse"
	case "DeleteChains":
		err = w.handleDeleteChain(cmd.Data)
		response.Type = "DeleteChainsResponse"

	case "RotateSecret":
		data, _ := cmd.Data.(map[string]interface{})
		err = w.handleRotateSecret(data)
		response.Type = "RotateSecretResponse"

	// Limiter 相关命令
	case "AddLimiters":
		err = w.handleAddLimiter(cmd.Data)
		response.Type = "AddLimitersResponse"
	case "UpdateLimiters":
		err = w.handleUpdateLimiter(cmd.Data)
		response.Type = "UpdateLimitersResponse"
	case "DeleteLimiters":
		err = w.handleDeleteLimiter(cmd.Data)
		response.Type = "DeleteLimitersResponse"
	case "AddCLimiters":
		err = w.handleAddCLimiter(cmd.Data)
		response.Type = "AddCLimitersResponse"
	case "UpdateCLimiters":
		err = w.handleUpdateCLimiter(cmd.Data)
		response.Type = "UpdateCLimitersResponse"
	case "DeleteCLimiters":
		err = w.handleDeleteCLimiter(cmd.Data)
		response.Type = "DeleteCLimitersResponse"

	// TCP Ping 诊断命令（只读，不需要保存配置）
	case "TcpPing":
		response.Type = "TcpPingResponse"
		var tcpPingResult TcpPingResponse
		tcpPingResult, err = w.handleTcpPing(ctx, cmd.Data)
		response.Data = tcpPingResult
		// needSaveConfig = false (默认值)

	// UDP Ping 诊断命令（只读，不需要保存配置）
	case "UdpPing":
		var udpPingResult TcpPingResponse
		udpPingResult, err = w.handleUdpPing(cmd.Data)
		response.Type = "UdpPingResponse"
		response.Data = udpPingResult

	// 路由追踪（只读，回程线路识别用）
	case "Traceroute":
		var traceResult TracerouteResponse
		traceResult, err = w.handleTraceroute(cmd.Data)
		response.Type = "TracerouteResponse"
		response.Data = traceResult

	// Service monitor check (read-only)
	case "ServiceMonitorCheck":
		var checkResult ServiceMonitorCheckResult
		checkResult, err = w.handleServiceMonitorCheck(cmd.Data)
		response.Type = "ServiceMonitorCheckResponse"
		response.Data = checkResult

	// Protocol blocking switches
	case "SetProtocol":
		err = w.handleSetProtocol(cmd.Data)
		response.Type = "SetProtocolResponse"

	// 升级 Agent 命令（异步执行，不需要保存配置）
	case "UpgradeAgent":
		err = w.handleUpgradeAgent(cmd.Data)
		response.Type = "UpgradeAgentResponse"
		// needSaveConfig = false (默认值)

	// 面板删除服务器时卸载 Agent（先回复，再异步卸载）
	case "UninstallAgent":
		err = w.handleUninstallAgent()
		response.Type = "UninstallAgentResponse"

	// 回退 Agent 到旧版本
	case "RollbackAgent":
		err = w.handleRollbackAgent(cmd.Data)
		response.Type = "RollbackAgentResponse"
		// needSaveConfig = false (默认值)

	// 节点调优：读取 / 应用 sysctl 网络参数
	case "TuneStatus", "TuneApply", "TuneStart", "TuneCancel":
		response.Type = cmd.Type + "Response"
		response.Data, err = handleTuneCommand(cmd.Type, cmd.Data)

	// 代理内核（Xray / sing-box / Snell）及 443 端口复用相关命令，由 kernel.Manager 自行串行化
	case "KernelApply", "KernelControl", "KernelStatus", "KernelMuxApply":
		response.Type = cmd.Type + "Response"
		response.Data, err = handleKernelCommand(cmd.Type, cmd.Data)

	default:
		err = fmt.Errorf("未知命令类型: %s", cmd.Type)
		response.Type = "UnknownCommandResponse"
		response.ErrorCode = "unsupported_command"
	}

	// 发送响应
	if err != nil {
		response.Success = false
		response.Message = err.Error()
	} else {
		response.Success = true
		response.Message = "OK"
	}

	w.sendResponse(response)
}

// Service 命令处理函数

// preprocessDurationFields 预处理 JSON 数据中的 duration 字段
func (w *WebSocketReporter) preprocessDurationFields(jsonData []byte) ([]byte, error) {
	var rawData interface{}
	if err := json.Unmarshal(jsonData, &rawData); err != nil {
		return nil, err
	}

	// 递归处理 duration 字段
	processed := w.processDurationInData(rawData)

	return json.Marshal(processed)
}

// processDurationInData 递归处理数据中的 duration 字段

// processDurationInData 递归处理数据中的 duration 字段
func (w *WebSocketReporter) processDurationInData(data interface{}) interface{} {
	switch v := data.(type) {
	case []interface{}:
		// 处理数组
		for i, item := range v {
			v[i] = w.processDurationInData(item)
		}
		return v
	case map[string]interface{}:
		// 处理对象
		for key, value := range v {
			if key == "selector" {
				// 处理 selector 对象中的 failTimeout
				if selectorObj, ok := value.(map[string]interface{}); ok {
					if failTimeoutVal, exists := selectorObj["failTimeout"]; exists {
						if failTimeoutStr, ok := failTimeoutVal.(string); ok {
							// 将字符串格式的 duration 转换为纳秒数
							if duration, err := time.ParseDuration(failTimeoutStr); err == nil {
								selectorObj["failTimeout"] = int64(duration)
							}
						}
					}
				}
			}
			v[key] = w.processDurationInData(value)
		}
		return v
	default:
		return v
	}
}

// applySecretRotation 持久化面板回传的长期 Secret 并切换当前会话加密器。
