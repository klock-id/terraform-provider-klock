package provider

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/klock-id/terraform-provider-klock/internal/client"
)

func warnWriteOnlySecretWithoutVersion(diags *diag.Diagnostics, attrPath path.Path, secretName, versionName string, secretCfg types.String, versionCfg types.Int64) {
	if !secretCfg.IsNull() && !secretCfg.IsUnknown() && versionCfg.IsNull() {
		diags.AddAttributeWarning(
			attrPath,
			fmt.Sprintf("Write-only %s configured without %s", secretName, versionName),
			fmt.Sprintf("%s is write-only and not stored in Terraform state. Set %s explicitly and increment it whenever %s changes so updates are applied.", secretName, versionName, secretName),
		)
	}
}

func checkWriteOnlySecretUpdate(diags *diag.Diagnostics, attrPath path.Path, secretName, versionName string, secretCfg types.String, planVersion, stateVersion types.Int64, forwardedByTargetChange bool) {
	if planVersion.IsUnknown() || stateVersion.IsUnknown() {
		return
	}
	if !planVersion.Equal(stateVersion) {
		if secretCfg.IsNull() {
			diags.AddAttributeError(
				attrPath,
				fmt.Sprintf("Missing %s for version change", secretName),
				fmt.Sprintf("%s changed, but %s is not set in configuration. Set %s to update the credential.", versionName, secretName, secretName),
			)
		}
		return
	}
	if !forwardedByTargetChange && !secretCfg.IsNull() && !secretCfg.IsUnknown() {
		diags.AddAttributeWarning(
			attrPath,
			fmt.Sprintf("Write-only %s unchanged without %s bump", secretName, versionName),
			fmt.Sprintf("%s is set in configuration, but %s is unchanged (%d). Because write-only attributes are not stored in state, changes to %s are ignored on update unless %s is incremented.", secretName, versionName, stateVersion.ValueInt64(), secretName, versionName),
		)
	}
}

func stepUpHint(err error) string {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) && apiErr.Code == "step_up_required" {
		return err.Error() + " — this change requires recent strong authentication (step-up). API-key-only credentials cannot satisfy step-up unless the server is configured with a step-up bridge."
	}
	return err.Error()
}

func stringSliceFromList(ctx context.Context, list types.List, diags *diag.Diagnostics) []string {
	if list.IsNull() || list.IsUnknown() {
		return nil
	}
	var out []string
	diags.Append(list.ElementsAs(ctx, &out, false)...)
	return out
}

func stringSlicePtrFromList(ctx context.Context, list types.List, diags *diag.Diagnostics) *[]string {
	if list.IsNull() || list.IsUnknown() {
		return nil
	}
	out := make([]string, 0)
	diags.Append(list.ElementsAs(ctx, &out, false)...)
	return &out
}

func stringSliceFromSet(ctx context.Context, set types.Set, diags *diag.Diagnostics) []string {
	if set.IsNull() || set.IsUnknown() {
		return nil
	}
	out := make([]string, 0)
	diags.Append(set.ElementsAs(ctx, &out, false)...)
	return out
}

func listFromStringSlice(vals []string) types.List {
	elems := make([]attr.Value, len(vals))
	for i, v := range vals {
		elems[i] = types.StringValue(v)
	}
	return types.ListValueMust(types.StringType, elems)
}

func setFromStringSlice(vals []string) types.Set {
	elems := make([]attr.Value, len(vals))
	for i, v := range vals {
		elems[i] = types.StringValue(v)
	}
	return types.SetValueMust(types.StringType, elems)
}

func mapFromStringMap(vals map[string]string) types.Map {
	elems := make(map[string]attr.Value, len(vals))
	for k, v := range vals {
		elems[k] = types.StringValue(v)
	}
	return types.MapValueMust(types.StringType, elems)
}

func stringMapPtrFromMap(ctx context.Context, m types.Map, diags *diag.Diagnostics) *map[string]string {
	if m.IsNull() || m.IsUnknown() {
		return nil
	}
	out := make(map[string]string)
	diags.Append(m.ElementsAs(ctx, &out, false)...)
	return &out
}

func stringPtr(v types.String) *string {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	s := v.ValueString()
	return &s
}

func boolPtr(v types.Bool) *bool {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	b := v.ValueBool()
	return &b
}

func intPtr(v types.Int64) *int {
	if v.IsNull() || v.IsUnknown() {
		return nil
	}
	n := v.ValueInt64()
	if n > math.MaxInt || n < math.MinInt {
		return nil
	}
	i := int(n)
	return &i
}

func stringSlicePtrFromSet(ctx context.Context, set types.Set, diags *diag.Diagnostics) *[]string {
	if set.IsNull() || set.IsUnknown() {
		return nil
	}
	out := make([]string, 0)
	diags.Append(set.ElementsAs(ctx, &out, false)...)
	return &out
}

func boolMapFromMap(ctx context.Context, m types.Map, diags *diag.Diagnostics) map[string]bool {
	if m.IsNull() || m.IsUnknown() {
		return map[string]bool{}
	}
	out := make(map[string]bool)
	diags.Append(m.ElementsAs(ctx, &out, false)...)
	return out
}

func mapFromBoolMap(vals map[string]bool) types.Map {
	elems := make(map[string]attr.Value, len(vals))
	for k, v := range vals {
		elems[k] = types.BoolValue(v)
	}
	return types.MapValueMust(types.BoolType, elems)
}

func reconcileTimestamp(existing types.String, serverTime *time.Time) types.String {
	if serverTime == nil {
		return types.StringNull()
	}
	if !existing.IsNull() && !existing.IsUnknown() {
		if parsed, err := time.Parse(time.RFC3339, existing.ValueString()); err == nil && parsed.Equal(*serverTime) {
			return existing
		}
	}
	return types.StringValue(serverTime.UTC().Format(time.RFC3339))
}

func normalizeRFC3339UTC(v types.String) types.String {
	if v.IsNull() || v.IsUnknown() {
		return v
	}
	parsed, err := time.Parse(time.RFC3339, v.ValueString())
	if err != nil {
		return v
	}
	return types.StringValue(parsed.UTC().Format(time.RFC3339))
}
