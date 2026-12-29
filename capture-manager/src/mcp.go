package main

import (
	"context"
	"net/http"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var tools = []struct{ name, description, fields string }{
	{"list_devices", "List configured capture devices, MACs and selected domains", ""},
	{"get_device", "Get one configured capture device", "device_id!"},
	{"create_device", "Add a capture device; explicit domains and MACs are required", "name! note macs! domains cidrs enabled"},
	{"update_device", "Update a capture device; empty domains leaves it direct without interception", "device_id! name note macs domains cidrs enabled"},
	{"delete_device", "Remove a capture device and its DNAT rules", "device_id!"},
	{"search_flows", "List captured flows; RFC3339 time bounds, max 500", "device_id host from to limit"},
	{"get_flow", "Read one captured flow", "flow_id!"},
	{"get_policy", "Read devices and current policy revision", ""},
	{"get_status", "Read capture, proxy and firewall status", ""},
	{"list_scripts", "List saved JavaScript capture scripts", ""},
	{"create_script", "Validate and store a flow script", "name! code! domains device_ids enabled type"},
	{"update_script", "Validate and hot-update a flow script", "script_id! name code domains device_ids enabled type"},
	{"delete_script", "Delete a script and its private persistent store", "script_id!"},
	{"list_script_runs", "List recent script runs", "script_id limit"},
}

func (service *app) mcpHandler() http.Handler {
	svc := server.NewMCPServer("capture-manager", "0.2.22", server.WithToolCapabilities(false))
	for _, tool := range tools {
		options := []mcp.ToolOption{mcp.WithDescription(tool.description)}
		for _, field := range strings.Fields(tool.fields) {
			name := strings.TrimSuffix(field, "!")
			var flags []mcp.PropertyOption
			if field != name {
				flags = append(flags, mcp.Required())
			}
			switch name {
			case "device_id", "script_id", "flow_id", "limit":
				options = append(options, mcp.WithNumber(name, flags...))
			case "enabled":
				options = append(options, mcp.WithBoolean(name, flags...))
			default:
				options = append(options, mcp.WithString(name, flags...))
			}
		}
		svc.AddTool(mcp.NewTool(tool.name, options...), func(ctx context.Context, input mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			args := request{}
			if err := decode(strings.NewReader(asJSON(input.GetArguments())), &args); err != nil {
				return mcp.NewToolResultError("invalid tool arguments"), nil
			}
			args.Action = tool.name
			output, err := service.call(ctx, args)
			if err != nil {
				return mcp.NewToolResultError(publicError(err)), nil
			}
			return mcp.NewToolResultText(asJSON(output)), nil
		})
	}
	return server.NewStreamableHTTPServer(svc, server.WithStateLess(true))
}
