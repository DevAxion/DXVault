package azure

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type armSnapshotList struct {
	Value []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Properties struct {
			CreationData struct {
				SourceResourceID string `json:"sourceResourceId"`
			} `json:"creationData"`
		} `json:"properties"`
	} `json:"value"`
	NextLink string `json:"nextLink"`
}

// CleanupVM removes leftover dxvault-* snapshots of this VM's managed disks (e.g. after the
// proxy was killed mid-backup). A snapshot is removed only when BOTH its name follows the
// backup naming scheme for this VM AND its source disk belongs to this VM, so snapshots of
// other VMs or ones created by people are never touched.
func (d *Driver) CleanupVM(ctx context.Context, vmMoRef string) ([]string, error) {
	vm, err := d.ResolveVM(ctx, vmMoRef)
	if err != nil {
		return nil, err
	}
	parts := strings.Split(vm.MoRef, ":")
	if len(parts) != 3 || parts[0] != "azure" {
		return nil, fmt.Errorf("invalid azure moref %q", vm.MoRef)
	}
	rg := parts[1]

	vmDisks := make(map[string]bool, len(vm.Disks))
	for _, dk := range vm.Disks {
		vmDisks[strings.ToLower(dk.FileName)] = true
	}
	nameRe := regexp.MustCompile(`^dxvault-` + regexp.QuoteMeta(sanitizeAzName(vm.Name)) + `-\d+-\d{14}$`)

	var actions []string
	next := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/snapshots?api-version=%s",
		url.PathEscape(d.subscriptionID), url.PathEscape(rg), diskAPIVer)
	for next != "" {
		var page armSnapshotList
		if err := d.armJSON(ctx, http.MethodGet, next, nil, &page); err != nil {
			return actions, fmt.Errorf("list snapshots in %s: %w", rg, err)
		}
		for _, s := range page.Value {
			if !nameRe.MatchString(s.Name) || !vmDisks[strings.ToLower(s.Properties.CreationData.SourceResourceID)] {
				continue
			}
			// A snapshot with an active SAS export cannot be deleted; revoke it first.
			_ = d.endGetAccess(ctx, rg, "snapshots", s.Name)
			delPath := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/snapshots/%s?api-version=%s",
				url.PathEscape(d.subscriptionID), url.PathEscape(rg), url.PathEscape(s.Name), diskAPIVer)
			delCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
			err := d.armJSON(delCtx, http.MethodDelete, delPath, nil, nil)
			cancel()
			if err != nil {
				actions = append(actions, fmt.Sprintf("DeleteSnapshot %s failed: %v", s.Name, err))
				continue
			}
			actions = append(actions, fmt.Sprintf("Removed snapshot %s (%s)", s.Name, s.ID))
		}
		next = ""
		if page.NextLink != "" {
			if u, err := url.Parse(page.NextLink); err == nil {
				next = u.RequestURI() // nextLink is absolute; armJSON prepends the ARM base
			}
		}
	}
	if len(actions) == 0 {
		actions = append(actions, "No dxvault snapshots found for VM.")
	}
	return actions, nil
}
