// Copyright Latchet contributors
// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/latchet-dev/terraform-provider-latchet/internal/client"
)

func configureClient(providerData any, diags *diag.Diagnostics) *client.Client {
	if providerData == nil {
		return nil
	}
	c, ok := providerData.(*client.Client)
	if !ok {
		diags.AddError(
			"Unexpected Provider Data Type",
			fmt.Sprintf("Expected *client.Client, got %T. Please report this issue.", providerData),
		)
		return nil
	}
	return c
}

func parseImportID(raw string, expectedParts int, formatHint string) ([]string, error) {
	parts := strings.Split(raw, "/")
	if len(parts) != expectedParts {
		return nil, fmt.Errorf("expected import ID in format %q, got %q", formatHint, raw)
	}
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			return nil, fmt.Errorf("expected non-empty segments in import ID %q (format: %q)", raw, formatHint)
		}
	}
	return parts, nil
}

// canonicalizeJSON normalizes a JSON document so equivalent objects with
// different formatting or key order compare equal in Terraform state.
func canonicalizeJSON(raw []byte) (string, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", err
	}
	out, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func stringPointerValue(p *string) types.String {
	if p == nil {
		return types.StringNull()
	}
	return types.StringValue(*p)
}

func int32PointerValue(p *int32) types.Int64 {
	if p == nil {
		return types.Int64Null()
	}
	return types.Int64Value(int64(*p))
}

func stringSliceToList(ctx context.Context, items []string) (types.List, diag.Diagnostics) {
	if items == nil {
		items = []string{}
	}
	return types.ListValueFrom(ctx, types.StringType, items)
}

func listToStringSlice(ctx context.Context, list types.List) ([]string, diag.Diagnostics) {
	if list.IsNull() || list.IsUnknown() {
		return nil, nil
	}
	var out []string
	diags := list.ElementsAs(ctx, &out, false)
	return out, diags
}
