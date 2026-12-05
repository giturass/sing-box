package httpdebug

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/dop251/goja"
	"github.com/dop251/goja/file"
	"github.com/dop251/goja/parser"
)

const scriptStorageTemporary = ".pending"

type scriptNamespace struct {
	values map[string]string
	bytes  int
}

type scriptStore struct {
	directory  string
	gate       chan struct{}
	namespaces map[string]scriptNamespace
	totalBytes int
}

type scriptStorageDocument struct {
	Version int               `json:"version"`
	Values  map[string]string `json:"values"`
}

func validateStorageNamespace(namespace string) error {
	if namespace == "" { // The shared default namespace preserves Surge key semantics.
		return nil
	}
	for i, c := range namespace {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return errors.New("invalid storage_namespace: use ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit")
	}
	return nil
}

func (p *ScriptProgram) needsStorage() bool {
	return len(p.http)+len(p.stream)+len(p.tasks) > 0
}

func scriptDefaultStorageKey(source, path, reference string, resources map[string]RewriteResource, identities ...string) string {
	identity := source
	if path == "" && reference == "" && len(identities) > 0 {
		if ast, err := parser.ParseFile(nil, "storage.js", source, 0, parser.WithDisableSourceMaps); err == nil {
			if data, err := json.Marshal(scriptStorageAST(reflect.ValueOf(ast))); err == nil {
				identity = "inline-ast-v1:" + string(data)
			}
		}
	}
	if reference != "" {
		resource := resources[reference]
		identity = resource.DataType + ":" + resource.Data
	}
	if path != "" {
		identity = path
	}
	sum := sha256.Sum256([]byte(identity))
	return "script." + hex.EncodeToString(sum[:])
}

// Only preparation opens storage. Config validation never reads or writes
// device data. The Store owns one shared instance across service reloads,
// including preparation while old scripts are still finishing their writes.
func openScriptStore(directory string) (*scriptStore, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(directory)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("script storage directory must not be a symlink")
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	store := &scriptStore{directory: directory, gate: make(chan struct{}, 1), namespaces: make(map[string]scriptNamespace)}
	for _, entry := range entries {
		name := entry.Name()
		// A crash before rename leaves an uncommitted snapshot. Never promote
		// it to stored data or follow a symlink during recovery.
		if name == scriptStorageTemporary {
			if !entry.Type().IsRegular() {
				if err = os.Rename(filepath.Join(directory, name), filepath.Join(directory, name+".corrupt-"+rand.Text())); err != nil {
					return nil, err
				}
				continue
			}
			if err = os.Remove(filepath.Join(directory, name)); err != nil {
				return nil, err
			}
			continue
		}
		namespace := strings.TrimSuffix(name, ".json")
		if namespace == "" || !strings.HasSuffix(name, ".json") || validateStorageNamespace(namespace) != nil {
			continue
		}
		namespaceData, err := readScriptNamespace(filepath.Join(directory, name), entry)
		if err != nil {
			quarantine := name + ".corrupt-" + rand.Text()
			renameErr := os.Rename(filepath.Join(directory, name), filepath.Join(directory, quarantine))
			writeLog("warn", fmt.Sprintf("Script storage %q isolated: %v", namespace, err))
			if renameErr != nil {
				return nil, fmt.Errorf("isolate script storage %q: %w", namespace, renameErr)
			}
			continue
		}
		store.totalBytes += namespaceData.bytes
		store.namespaces[namespace] = namespaceData
	}
	return store, nil
}

func readScriptNamespace(path string, entry os.DirEntry) (scriptNamespace, error) {
	info, err := entry.Info()
	if err != nil {
		return scriptNamespace{}, err
	}
	if !info.Mode().IsRegular() {
		return scriptNamespace{}, errors.New("namespace is not a regular file")
	}
	handle, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return scriptNamespace{}, err
	}
	defer handle.Close()
	info, err = handle.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return scriptNamespace{}, errors.New("namespace is not a regular file")
	}
	data, err := io.ReadAll(handle)
	if err != nil {
		return scriptNamespace{}, err
	}
	if !utf8.Valid(data) {
		return scriptNamespace{}, errors.New("namespace is not UTF-8")
	}
	var document struct {
		Version int                `json:"version"`
		Values  map[string]*string `json:"values"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err = decoder.Decode(&document); err != nil {
		return scriptNamespace{}, err
	}
	if decoder.Decode(new(any)) != io.EOF || document.Version != 1 || len(document.Values) == 0 {
		return scriptNamespace{}, errors.New("invalid namespace document")
	}
	values := make(map[string]string, len(document.Values))
	for key, value := range document.Values {
		if value == nil || validScriptStorageKey(key) != nil || !utf8.ValidString(*value) {
			return scriptNamespace{}, errors.New("invalid namespace entry")
		}
		values[key] = *value
	}
	return scriptNamespace{values, len(data)}, nil
}

func validScriptStorageKey(key string) error {
	if key == "" || !utf8.ValidString(key) {
		return errors.New("storage key must be a nonempty UTF-8 string")
	}
	return nil
}

func (s *scriptStore) lock(ctx context.Context) error {
	select {
	case s.gate <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-s.gate
			return err
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *scriptStore) read(ctx context.Context, namespace, key string) (string, bool, error) {
	if err := s.lock(ctx); err != nil {
		return "", false, err
	}
	defer func() { <-s.gate }()
	value, found := s.namespaces[namespace].values[key]
	return value, found, nil
}

// Each write commits a complete namespace before changing the cache.
// Concurrent writes to different keys never overwrite a
// stale snapshot. A read followed by a write is not a multi-operation transaction.
func (s *scriptStore) write(ctx context.Context, namespace, key string, value *string) error {
	if namespace == "" {
		return errors.New("storage requires storage_namespace")
	}
	if err := validateStorageNamespace(namespace); err != nil {
		return err
	}
	if err := validScriptStorageKey(key); err != nil {
		return err
	}
	if value != nil && !utf8.ValidString(*value) {
		return errors.New("storage value is not UTF-8")
	}
	if err := s.lock(ctx); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	return s.writeLocked(ctx, namespace, key, value)
}

func (s *scriptStore) writeLocked(ctx context.Context, namespace, key string, value *string) error {
	old := s.namespaces[namespace]
	current, found := old.values[key]
	if value == nil && !found || value != nil && found && current == *value {
		return nil
	}
	values := maps.Clone(old.values)
	if values == nil {
		values = make(map[string]string)
	}
	if value == nil {
		delete(values, key)
	} else {
		values[key] = *value
	}
	if len(values) == 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := os.Remove(filepath.Join(s.directory, namespace+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		delete(s.namespaces, namespace)
		s.totalBytes -= old.bytes
		return nil
	}
	data, err := json.Marshal(scriptStorageDocument{1, values})
	if err != nil {
		return err
	}
	nextTotal := s.totalBytes - old.bytes + len(data)
	if err = s.commit(ctx, namespace+".json", data); err != nil {
		return err
	}
	s.namespaces[namespace] = scriptNamespace{values, len(data)}
	s.totalBytes = nextTotal
	return nil
}

func (s *scriptStore) commit(ctx context.Context, name string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	temporary := filepath.Join(s.directory, scriptStorageTemporary)
	file, err := os.OpenFile(temporary, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		file.Close()
		os.Remove(temporary)
	}()
	if written, err := file.Write(data); err != nil {
		return err
	} else if written != len(data) {
		return io.ErrShortWrite
	}
	if err = file.Sync(); err != nil {
		return err
	}
	if err = file.Close(); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return os.Rename(temporary, filepath.Join(s.directory, name))
}

func installScriptStorage(vm *goja.Runtime, ctx context.Context, store *scriptStore, namespace, label string, defaultKeys ...string) {
	if namespace == "" {
		namespace = "default"
	}
	defaultKey := label
	if len(defaultKeys) > 0 {
		defaultKey = defaultKeys[0]
	}
	stringify, _ := goja.AssertFunction(vm.Get("JSON").ToObject(vm).Get("stringify"))
	warned := false
	check := func() error {
		if store == nil {
			return errors.New("persistent storage requires the running local service")
		}
		return ctx.Err()
	}
	keyValue := func(value goja.Value) string {
		if missingScriptValue(value) {
			return defaultKey
		}
		if value.ExportType() != reflect.TypeFor[string]() {
			panic(vm.NewTypeError("storage key must be a string"))
		}
		key := value.String()
		if err := validScriptStorageKey(key); err != nil {
			panic(vm.NewTypeError("%s", err))
		}
		return key
	}
	_ = vm.Set("$persistentStore", map[string]any{
		"read": func(call goja.FunctionCall) goja.Value {
			key := keyValue(call.Argument(0))
			if err := check(); err != nil {
				panic(vm.NewGoError(err))
			}
			legacy := ""
			if missingScriptValue(call.Argument(0)) && len(defaultKeys) > 1 {
				legacy = defaultKeys[1]
			}
			value, found, err := store.readDefault(ctx, namespace, key, legacy)
			if err != nil {
				panic(vm.NewGoError(err))
			}
			if !found {
				return goja.Null()
			}
			return vm.ToValue(value)
		},
		"write": func(call goja.FunctionCall) goja.Value {
			key := keyValue(call.Argument(1))
			var data *string
			if value := call.Argument(0); !goja.IsNull(value) && !missingScriptValue(value) {
				if value.ExportType() != reflect.TypeFor[string]() {
					encoded, err := stringify(goja.Undefined(), value)
					if err != nil || missingScriptValue(encoded) {
						return vm.ToValue(false)
					}
					value = encoded
				}
				text := value.String()
				data = &text
			}
			err := check()
			if err == nil {
				if data == nil && missingScriptValue(call.Argument(1)) && len(defaultKeys) > 1 && defaultKeys[1] != key {
					err = store.write(ctx, namespace, defaultKeys[1], nil)
				}
				if err == nil {
					err = store.write(ctx, namespace, key, data)
				}
			}
			if err != nil && !warned {
				warned = true
				writeLog("warn", label+": storage write failed: "+err.Error())
			}
			return vm.ToValue(err == nil)
		},
	})
}

// Preserve syntax and literal values, omitting only parser source positions and
// source excerpts. Comments/formatting cannot strand unnamed inline storage,
// while unrelated scripts at the same array index keep distinct identities.
func scriptStorageAST(value reflect.Value) any {
	if !value.IsValid() {
		return nil
	}
	if value.Type() == reflect.TypeFor[file.Idx]() {
		return nil
	}
	switch value.Kind() {
	case reflect.Interface, reflect.Pointer:
		if value.IsNil() {
			return nil
		}
		return scriptStorageAST(value.Elem())
	case reflect.Struct:
		result := []any{value.Type().String()}
		for i := 0; i < value.NumField(); i++ {
			field := value.Type().Field(i)
			if !field.IsExported() || field.Type == reflect.TypeFor[file.Idx]() || field.Name == "File" || field.Name == "Source" {
				continue
			}
			result = append(result, field.Name, scriptStorageAST(value.Field(i)))
		}
		return result
	case reflect.Slice, reflect.Array:
		result := make([]any, value.Len())
		for i := range result {
			result[i] = scriptStorageAST(value.Index(i))
		}
		return result
	case reflect.Float32, reflect.Float64:
		// Valid JavaScript literals such as 1e999 produce Infinity in the AST.
		// Encoding these as JSON numbers would fail and revert identity to raw
		// source, making comments/whitespace unexpectedly change the storage key.
		number := value.Float()
		if math.IsInf(number, 1) {
			return []string{"float", "+Infinity"}
		}
		if math.IsInf(number, -1) {
			return []string{"float", "-Infinity"}
		}
		if math.IsNaN(number) {
			return []string{"float", "NaN"}
		}
		return number
	default:
		return value.Interface()
	}
}

// ScriptStorageSnapshot works while stopped as well as during service execution;
// the shared store and namespace gate prevent stale snapshots overwriting writes.
func ScriptStorageSnapshot(directory string) (string, error) {
	s, err := scriptStoreForUI(directory)
	if err != nil {
		return "", err
	}
	if err = s.lock(context.Background()); err != nil {
		return "", err
	}
	defer func() { <-s.gate }()
	type namespaceInfo struct {
		Name   string            `json:"name"`
		Bytes  int               `json:"bytes"`
		Values map[string]string `json:"values"`
	}
	result := struct {
		Namespaces []namespaceInfo `json:"namespaces"`
		Corrupt    []string        `json:"corrupt"`
	}{Namespaces: []namespaceInfo{}, Corrupt: []string{}}
	for name, namespace := range s.namespaces {
		result.Namespaces = append(result.Namespaces, namespaceInfo{name, namespace.bytes, namespace.values})
	}
	slices.SortFunc(result.Namespaces, func(a, b namespaceInfo) int { return strings.Compare(a.Name, b.Name) })
	entries, err := os.ReadDir(s.directory)
	if err != nil {
		return "", err
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name(), ".corrupt-") {
			result.Corrupt = append(result.Corrupt, entry.Name())
		}
	}
	data, err := json.Marshal(result)
	return string(data), err
}

func ClearScriptStorage(directory, namespace string) error {
	if err := validateStorageNamespace(namespace); err != nil {
		return err
	}
	managerMu.Lock()
	defer managerMu.Unlock()
	if profileProcessing != nil || active.Load() != nil {
		return errors.New("stop the local service and capture before clearing script storage")
	}
	s, err := scriptStoreForUILocked(directory)
	if err != nil {
		return err
	}
	if err = s.lock(context.Background()); err != nil {
		return err
	}
	defer func() { <-s.gate }()
	entries, err := os.ReadDir(s.directory)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		selected := name == namespace+".json" || strings.HasPrefix(name, namespace+".json.corrupt-")
		if namespace == "" {
			selected = strings.HasSuffix(name, ".json") || strings.Contains(name, ".corrupt-")
		}
		if !selected {
			continue
		}
		if err = os.Remove(filepath.Join(s.directory, name)); err != nil {
			return err
		}
		key := strings.TrimSuffix(name, ".json")
		if old, ok := s.namespaces[key]; ok {
			s.totalBytes -= old.bytes
			delete(s.namespaces, key)
		}
	}
	return nil
}

func scriptStoreForUI(directory string) (*scriptStore, error) {
	managerMu.Lock()
	defer managerMu.Unlock()
	return scriptStoreForUILocked(directory)
}

func scriptStoreForUILocked(directory string) (*scriptStore, error) {
	if err := openLocked(directory); err != nil {
		return nil, err
	}
	if store.scriptStorage == nil {
		var err error
		store.scriptStorage, err = openScriptStore(filepath.Join(directory, "script-storage"))
		if err != nil {
			return nil, err
		}
	}
	return store.scriptStorage, nil
}

func (s *scriptStore) readDefault(ctx context.Context, namespace, key, legacy string) (string, bool, error) {
	if err := s.lock(ctx); err != nil {
		return "", false, err
	}
	defer func() { <-s.gate }()
	if value, found := s.namespaces[namespace].values[key]; found {
		return value, true, nil
	}
	if legacy == "" || legacy == key {
		return "", false, nil
	}
	value, found := s.namespaces[namespace].values[legacy]
	if !found {
		return "", false, nil
	}
	if err := s.writeLocked(ctx, namespace, key, &value); err != nil {
		return "", false, err
	}
	return value, true, nil
}
