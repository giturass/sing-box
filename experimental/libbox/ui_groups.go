package libbox

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service/filemanager"
)

// GetUIConfigGroups projects the configured groups while the Android service is
// stopped. It reads the same selector cache as Selector.Start; it does not start
// a service or invent URL-test results for a group that has not run.
func GetUIConfigGroups(config string) ([]OutboundGroup, error) {
	ctx := baseContext(nil)
	options, err := parseConfig(ctx, config)
	if err != nil {
		return nil, err
	}
	var groups []OutboundGroup
	// Keep ordinary profiles decode-only. Parameterized members and defaults
	// need the manager's actual derived tags, including first-peer aliases.
	if slices.ContainsFunc(options.Outbounds, uiGroupHasParameters) {
		err = withCheckedConfig(config, func(_ context.Context, checked option.Options, manager adapter.OutboundManager) error {
			groups, err = uiConfigGroups(checked, manager)
			return err
		})
	} else {
		groups, err = uiConfigGroups(options, nil)
	}
	if err != nil {
		return nil, err
	}
	if len(groups) == 0 {
		return groups, nil
	}
	path, cacheID := uiConfigGroupCache(ctx, options)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return groups, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read selector cache: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("selector cache is not a regular file")
	}
	if info.Size() == 0 {
		return nil, fmt.Errorf("selector cache is empty")
	}
	db, err := bbolt.Open(path, 0o666, &bbolt.Options{ReadOnly: true, Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("open selector cache: %w", err)
	}
	err = uiConfigGroupTransaction(db, true, func(tx *bbolt.Tx) error {
		selected := uiConfigGroupBucket(tx, cacheID, []byte("selected"))
		expand := uiConfigGroupBucket(tx, cacheID, []byte("group_expand"))
		for index := range groups {
			g := &groups[index]
			if g.Selectable && selected != nil {
				cached := string(selected.Get([]byte(g.Tag)))
				if slices.ContainsFunc(g.Items, func(item OutboundGroupItem) bool { return item.Tag == cached }) {
					g.Selected = cached
				}
			}
			if expand != nil {
				value := expand.Get([]byte(g.Tag))
				g.IsExpand = len(value) == 1 && value[0] == 1
			}
		}
		return nil
	})
	closeErr := db.Close()
	if err != nil {
		return nil, fmt.Errorf("read selector cache: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close selector cache: %w", closeErr)
	}
	return groups, nil
}

func uiGroupReferences(outbound option.Outbound) ([]option.OutboundReference, option.OutboundReference) {
	switch options := outbound.Options.(type) {
	case *option.SelectorOutboundOptions:
		return options.Outbounds, options.Default
	case *option.URLTestOutboundOptions:
		return options.Outbounds, option.OutboundReference{}
	}
	return nil, option.OutboundReference{}
}

func uiGroupHasParameters(outbound option.Outbound) bool {
	members, selected := uiGroupReferences(outbound)
	return len(selected.Parameters) > 0 || slices.ContainsFunc(members, func(member option.OutboundReference) bool {
		return len(member.Parameters) > 0
	})
}

func uiConfigGroups(options option.Options, manager adapter.OutboundManager) ([]OutboundGroup, error) {
	types := uiConfigOutboundTypes(options)
	var groups []OutboundGroup
	for index, outbound := range options.Outbounds {
		members, selected := uiGroupReferences(outbound)
		if len(members) == 0 {
			continue
		}
		g := OutboundGroup{Tag: uiConfigOutboundTag(outbound.Tag, index), Type: outbound.Type}
		for _, member := range members {
			if itemType, exists := types[member.Tag]; exists {
				tag := member.Tag
				if manager != nil {
					if err := manager.BindReference(member, &tag); err != nil {
						return nil, err
					}
				}
				g.Items = append(g.Items, OutboundGroupItem{Tag: tag, Type: itemType})
			}
		}
		// daemon.readGroups also excludes groups with no resolved members.
		if len(g.Items) == 0 {
			continue
		}
		if outbound.Type == C.TypeSelector {
			g.Selectable = true
			g.Selected = selected.Tag
			if manager != nil {
				if err := manager.BindReference(selected, &g.Selected); err != nil {
					return nil, err
				}
			}
			if g.Selected == "" {
				g.Selected = g.Items[0].Tag
			}
		}
		groups = append(groups, g)
	}
	return groups, nil
}

// SelectUIConfigGroup persists a stopped local profile's selector choice for
// the next Selector.Start. Android must serialize this with profile revisions,
// session changes and service startup; running groups use the daemon API.
func SelectUIConfigGroup(config, group, tag string) error {
	// Validate before opening or creating anything. Opening cachefile.CacheFile's
	// lifecycle here would prune unknown buckets or reset a corrupt database.
	var path string
	var cacheID []byte
	err := withCheckedConfig(config, func(ctx context.Context, options option.Options, manager adapter.OutboundManager) error {
		outbound, found := manager.Outbound(group)
		if !found {
			return fmt.Errorf("outbound group not found")
		}
		selector, ok := outbound.(adapter.OutboundGroup)
		if !ok || selector.Type() != C.TypeSelector {
			return fmt.Errorf("outbound group is not selectable")
		}
		if !slices.Contains(selector.All(), tag) {
			return fmt.Errorf("outbound is not a member of the selector")
		}
		path, cacheID = uiConfigGroupCache(ctx, options)
		return nil
	})
	if err != nil {
		return err
	}
	if info, statErr := os.Stat(path); statErr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("selector cache is not a regular file")
		}
		if info.Size() == 0 {
			return fmt.Errorf("selector cache is empty")
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("read selector cache: %w", statErr)
	}
	db, err := bbolt.Open(path, 0o666, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		return fmt.Errorf("open selector cache: %w", err)
	}
	err = uiConfigGroupTransaction(db, false, func(tx *bbolt.Tx) error {
		var bucket *bbolt.Bucket
		var err error
		if len(cacheID) == 0 {
			bucket, err = tx.CreateBucketIfNotExists([]byte("selected"))
		} else {
			var namespace *bbolt.Bucket
			namespace, err = tx.CreateBucketIfNotExists(cacheID)
			if err == nil {
				bucket, err = namespace.CreateBucketIfNotExists([]byte("selected"))
			}
		}
		if err != nil {
			return err
		}
		return bucket.Put([]byte(group), []byte(tag))
	})
	closeErr := db.Close()
	if err != nil {
		return fmt.Errorf("store selector cache: %w", err)
	}
	if closeErr != nil {
		return fmt.Errorf("close selector cache: %w", closeErr)
	}
	return nil
}

func uiConfigOutboundTag(tag string, index int) string {
	if tag == "" {
		return strconv.Itoa(index)
	}
	return tag
}

func uiConfigOutboundTypes(options option.Options) map[string]string {
	types := make(map[string]string, len(options.Outbounds)+len(options.Endpoints))
	for index, endpoint := range options.Endpoints {
		types[uiConfigOutboundTag(endpoint.Tag, index)] = endpoint.Type
	}
	for index, outbound := range options.Outbounds {
		// OutboundManager.Outbound resolves configured outbounds before endpoints.
		types[uiConfigOutboundTag(outbound.Tag, index)] = outbound.Type
	}
	return types
}

func uiConfigGroupCache(ctx context.Context, options option.Options) (string, []byte) {
	var cache option.CacheFileOptions
	if options.Experimental != nil && options.Experimental.CacheFile != nil {
		cache = *options.Experimental.CacheFile
	}
	if cache.Path == "" {
		cache.Path = "cache.db"
	}
	var cacheID []byte
	if cache.CacheID != "" {
		cacheID = append([]byte{0}, []byte(cache.CacheID)...)
	}
	// Android supplies PlatformLogWriter, so box.New uses this cache even when
	// experimental.cache_file.enabled is false or omitted.
	return filemanager.BasePath(ctx, cache.Path), cacheID
}

func uiConfigGroupBucket(tx *bbolt.Tx, cacheID, name []byte) *bbolt.Bucket {
	if len(cacheID) == 0 {
		return tx.Bucket(name)
	}
	namespace := tx.Bucket(cacheID)
	if namespace == nil {
		return nil
	}
	return namespace.Bucket(name)
}

func uiConfigGroupTransaction(db *bbolt.DB, readOnly bool, action func(*bbolt.Tx) error) (err error) {
	defer func() {
		if reason := recover(); reason != nil {
			err = fmt.Errorf("selector cache is corrupted: %v", reason)
		}
	}()
	check := func(tx *bbolt.Tx) error {
		var firstErr error
		for checkErr := range tx.Check() {
			if firstErr == nil {
				firstErr = checkErr
			}
		}
		return firstErr
	}
	if readOnly {
		return db.View(func(tx *bbolt.Tx) error {
			if err := check(tx); err != nil {
				return err
			}
			return action(tx)
		})
	}
	if err := db.View(check); err != nil {
		return err
	}
	return db.Update(action)
}
