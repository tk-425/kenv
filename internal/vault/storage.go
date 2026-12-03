package vault

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

const (
	vaultDirName              = ".kenv"
	vaultFileName             = "vault.age"
	backupDirName             = "backups"
	latestBackupMarkerName    = "LATEST"
	maxBackupSnapshots        = 10
	backupTimestampLayout     = "20060102T150405.000000000Z0700"
	backupSnapshotPrefix      = "vault-"
	backupSnapshotSuffix      = ".age"
	backupSnapshotPendingExt  = ".pending"
	backupSnapshotKindPre     = "pre"
	backupSnapshotKindPost    = "post"
)

var (
	ErrUnsafePath          = errors.New("unsafe vault path")
	ErrInsecurePermissions = errors.New("insecure permissions")
	ErrUnexpectedType      = errors.New("unexpected file type")
	ErrVaultMissing        = errors.New("vault does not exist")
	ErrBackupMissing       = errors.New("backup does not exist")
	ErrVaultChanged        = errors.New("vault changed while this command was running; nothing was saved; retry the command")
)

var (
	backupNow        = time.Now
	syncLiveVaultDir = syncDirectory
)

// Revision identifies the ciphertext a writer observed. The zero value means the vault was absent.
type Revision struct {
	digest  [sha256.Size]byte
	present bool
}

func CiphertextRevision(ciphertext []byte) Revision {
	return Revision{digest: sha256.Sum256(ciphertext), present: true}
}

// CommitResult is returned on successful replacement, even if subsequent maintenance failed.
type CommitResult struct {
	Warning error
}

type PathState int

const (
	PathMissing PathState = iota
	PathValid
	PathUnsafe
)

func VaultDirPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}

	return filepath.Join(home, vaultDirName), nil
}

func VaultFilePath() (string, error) {
	dir, err := VaultDirPath()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, vaultFileName), nil
}

func BackupDirPath() (string, error) {
	dir, err := VaultDirPath()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, backupDirName), nil
}

func LatestBackupMarkerPath() (string, error) {
	dir, err := BackupDirPath()
	if err != nil {
		return "", err
	}

	return filepath.Join(dir, latestBackupMarkerName), nil
}

type BackupSnapshot struct {
	Name          string
	Path          string
	Kind          string
	CreatedAt     time.Time
	Recommended   bool
}

func validateVaultDir(path string) (PathState, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PathMissing, nil
		}

		return PathUnsafe, fmt.Errorf("stat vault directory: %w", err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return PathUnsafe, fmt.Errorf("%w: vault directory is a symlink: %s", ErrUnsafePath, path)
	}
	if !info.IsDir() {
		return PathUnsafe, fmt.Errorf("%w: vault directory is not a directory: %s", ErrUnexpectedType, path)
	}
	if hasBroaderPermissions(info.Mode().Perm(), 0o700) {
		return PathUnsafe, fmt.Errorf("%w: vault directory %s must not be broader than 0700", ErrInsecurePermissions, path)
	}

	return PathValid, nil
}

func validateBackupDir(path string) (PathState, error) {
	return validateVaultDir(path)
}

func validateVaultFile(path string) (PathState, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PathMissing, nil
		}

		return PathUnsafe, fmt.Errorf("stat vault file: %w", err)
	}

	if info.Mode()&os.ModeSymlink != 0 {
		return PathUnsafe, fmt.Errorf("%w: vault file is a symlink: %s", ErrUnsafePath, path)
	}
	if !info.Mode().IsRegular() {
		return PathUnsafe, fmt.Errorf("%w: vault file is not a regular file: %s", ErrUnexpectedType, path)
	}
	if hasBroaderPermissions(info.Mode().Perm(), 0o600) {
		return PathUnsafe, fmt.Errorf("%w: vault file %s must not be broader than 0600", ErrInsecurePermissions, path)
	}

	return PathValid, nil
}

func validateBackupFile(path string) (PathState, error) {
	return validateVaultFile(path)
}

func hasBroaderPermissions(actual, allowed os.FileMode) bool {
	return actual&^allowed != 0
}

func LoadCiphertext() ([]byte, error) {
	path, err := VaultFilePath()
	if err != nil {
		return nil, err
	}

	return readCiphertext(path)
}

func readCiphertext(path string) ([]byte, error) {
	state, err := validateVaultFile(path)
	if err != nil {
		return nil, err
	}
	if state == PathMissing {
		return nil, ErrVaultMissing
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read vault ciphertext: %w", err)
	}

	return data, nil
}

// ObserveRevision captures the state of the live vault without unlocking it.
func ObserveRevision() (Revision, error) {
	ciphertext, err := LoadCiphertext()
	return observedRevision(ciphertext, err)
}

func observedRevision(ciphertext []byte, err error) (Revision, error) {
	if errors.Is(err, ErrVaultMissing) {
		return Revision{}, nil
	}
	if err != nil {
		return Revision{}, err
	}
	return CiphertextRevision(ciphertext), nil
}

func SaveCiphertext(ciphertext []byte, expected Revision) (CommitResult, error) {
	return commitCiphertext(ciphertext, expected, true)
}

func commitCiphertext(ciphertext []byte, expected Revision, recordPostBackup bool) (CommitResult, error) {
	dir, err := VaultDirPath()
	if err != nil {
		return CommitResult{}, err
	}
	if err := ensureVaultDir(dir); err != nil {
		return CommitResult{}, err
	}

	// Lock the stable directory inode, not the vault inode that rename replaces.
	lock, err := os.Open(dir)
	if err != nil {
		return CommitResult{}, fmt.Errorf("open vault directory for locking: %w", err)
	}
	defer lock.Close()
	for {
		err = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return CommitResult{}, fmt.Errorf("lock vault directory: %w", err)
	}

	path := filepath.Join(dir, vaultFileName)
	currentCiphertext, readErr := readCiphertext(path)
	current, err := observedRevision(currentCiphertext, readErr)
	if err != nil {
		return CommitResult{}, err
	}
	if current != expected {
		return CommitResult{}, ErrVaultChanged
	}

	backupDir := filepath.Join(dir, backupDirName)
	if err := ensureBackupDir(backupDir); err != nil {
		return CommitResult{}, err
	}
	if current.present {
		if _, err := writeBackupSnapshot(backupDir, backupSnapshotKindPre, currentCiphertext); err != nil {
			return CommitResult{}, err
		}
	}
	var postSnapshot BackupSnapshot
	if recordPostBackup {
		postSnapshot, err = writePendingBackupSnapshot(backupDir, backupSnapshotKindPost, ciphertext)
		if err != nil {
			return CommitResult{}, err
		}
	}

	if err := replaceVaultFile(dir, path, ciphertext); err != nil {
		return CommitResult{}, err
	}
	// Rename is the commit point. Nothing below should tell a caller to retry the write.
	if err := syncLiveVaultDir(dir); err != nil {
		return CommitResult{Warning: fmt.Errorf("vault replaced, but durability is uncertain and backup maintenance did not finish: %w", err)}, nil
	}
	if recordPostBackup || current.present {
		if err := maintainBackups(backupDir, postSnapshot); err != nil {
			return CommitResult{Warning: fmt.Errorf("vault saved, but backup maintenance failed: %w", err)}, nil
		}
	}
	return CommitResult{}, nil
}

func maintainBackups(dir string, pending BackupSnapshot) error {
	if pending.Name != "" {
		snapshot, err := finalizePendingBackupSnapshot(pending)
		if err != nil {
			return err
		}
		if err := updateLatestBackupMarker(dir, snapshot.Name); err != nil {
			return err
		}
	}
	return pruneBackupSnapshots(dir, maxBackupSnapshots)
}

func ensureVaultDir(path string) error {
	state, err := validateVaultDir(path)
	if err != nil {
		return err
	}
	if state == PathValid {
		return nil
	}
	if state == PathUnsafe {
		return fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}

	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create vault directory: %w", err)
	}

	state, err = validateVaultDir(path)
	if err != nil {
		return err
	}
	if state != PathValid {
		return fmt.Errorf("%w: vault directory %s was not created securely", ErrUnsafePath, path)
	}

	return nil
}

func ensureBackupDir(path string) error {
	state, err := validateBackupDir(path)
	if err != nil {
		return err
	}
	if state == PathValid {
		return nil
	}
	if state == PathUnsafe {
		return fmt.Errorf("%w: %s", ErrUnsafePath, path)
	}

	if err := os.Mkdir(path, 0o700); err != nil {
		return fmt.Errorf("create backup directory: %w", err)
	}

	state, err = validateBackupDir(path)
	if err != nil {
		return err
	}
	if state != PathValid {
		return fmt.Errorf("%w: backup directory %s was not created securely", ErrUnsafePath, path)
	}

	return nil
}

func replaceVaultFile(dir, path string, ciphertext []byte) error {
	tempFile, err := os.CreateTemp(dir, vaultFileName+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp vault file: %w", err)
	}

	tempPath := tempFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(0o600); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set temp vault file permissions: %w", err)
	}
	if _, err := tempFile.Write(ciphertext); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write temp vault file: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync temp vault file: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close temp vault file: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("rename temp vault file: %w", err)
	}

	cleanup = false
	return nil
}

func writeBackupSnapshot(dir, kind string, ciphertext []byte) (BackupSnapshot, error) {
	return writeBackupSnapshotWithSuffix(dir, kind, ciphertext, "")
}

func writePendingBackupSnapshot(dir, kind string, ciphertext []byte) (BackupSnapshot, error) {
	return writeBackupSnapshotWithSuffix(dir, kind, ciphertext, backupSnapshotPendingExt)
}

func writeBackupSnapshotWithSuffix(dir, kind string, ciphertext []byte, suffix string) (BackupSnapshot, error) {
	if kind != backupSnapshotKindPre && kind != backupSnapshotKindPost {
		return BackupSnapshot{}, fmt.Errorf("invalid backup snapshot kind %q", kind)
	}
	timestamp := backupNow().UTC()
	name := fmt.Sprintf("%s%s-%s%s%s", backupSnapshotPrefix, timestamp.Format(backupTimestampLayout), kind, backupSnapshotSuffix, suffix)
	path := filepath.Join(dir, name)
	if err := writeBackupFile(path, ciphertext); err != nil {
		return BackupSnapshot{}, err
	}
	if err := syncDirectory(dir); err != nil {
		return BackupSnapshot{}, err
	}

	return BackupSnapshot{
		Name:      name,
		Path:      path,
		Kind:      kind,
		CreatedAt: timestamp,
	}, nil
}

func finalizePendingBackupSnapshot(snapshot BackupSnapshot) (BackupSnapshot, error) {
	if !strings.HasSuffix(snapshot.Name, backupSnapshotPendingExt) {
		return snapshot, nil
	}
	finalName := strings.TrimSuffix(snapshot.Name, backupSnapshotPendingExt)
	finalPath := filepath.Join(filepath.Dir(snapshot.Path), finalName)
	if err := os.Rename(snapshot.Path, finalPath); err != nil {
		return BackupSnapshot{}, fmt.Errorf("finalize backup snapshot: %w", err)
	}
	if err := syncDirectory(filepath.Dir(snapshot.Path)); err != nil {
		return BackupSnapshot{}, err
	}
	snapshot.Name = finalName
	snapshot.Path = finalPath
	return snapshot, nil
}

func writeBackupFile(path string, ciphertext []byte) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create backup snapshot: %w", err)
	}
	if _, err := file.Write(ciphertext); err != nil {
		_ = file.Close()
		return fmt.Errorf("write backup snapshot: %w", err)
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return fmt.Errorf("sync backup snapshot: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close backup snapshot: %w", err)
	}

	return nil
}

func updateLatestBackupMarker(dir, snapshotName string) error {
	path := filepath.Join(dir, latestBackupMarkerName)
	tempFile, err := os.CreateTemp(dir, latestBackupMarkerName+".tmp-*")
	if err != nil {
		return fmt.Errorf("create latest backup marker temp file: %w", err)
	}
	tempPath := tempFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tempPath)
		}
	}()

	if err := tempFile.Chmod(0o600); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("set latest backup marker permissions: %w", err)
	}
	if _, err := tempFile.WriteString(snapshotName + "\n"); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("write latest backup marker: %w", err)
	}
	if err := tempFile.Sync(); err != nil {
		_ = tempFile.Close()
		return fmt.Errorf("sync latest backup marker: %w", err)
	}
	if err := tempFile.Close(); err != nil {
		return fmt.Errorf("close latest backup marker: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("rename latest backup marker: %w", err)
	}
	cleanup = false

	if err := syncDirectory(dir); err != nil {
		return err
	}

	return nil
}

func ListBackupSnapshots() ([]BackupSnapshot, error) {
	dir, err := BackupDirPath()
	if err != nil {
		return nil, err
	}
	state, err := validateBackupDir(dir)
	if err != nil {
		return nil, err
	}
	if state == PathMissing {
		return []BackupSnapshot{}, nil
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read backup directory: %w", err)
	}
	latestName, err := readLatestBackupMarker(dir)
	if err != nil && !errors.Is(err, ErrBackupMissing) {
		return nil, err
	}

	snapshots := make([]BackupSnapshot, 0, len(entries))
	for _, entry := range entries {
		if entry.Name() == latestBackupMarkerName || strings.HasSuffix(entry.Name(), backupSnapshotPendingExt) {
			continue
		}
		snapshot, ok, err := parseBackupSnapshot(dir, entry.Name())
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		snapshot.Recommended = snapshot.Kind == backupSnapshotKindPost && snapshot.Name == latestName
		snapshots = append(snapshots, snapshot)
	}

	slices.SortFunc(snapshots, func(a, b BackupSnapshot) int {
		if cmp := b.CreatedAt.Compare(a.CreatedAt); cmp != 0 {
			return cmp
		}
		return strings.Compare(b.Name, a.Name)
	})

	return snapshots, nil
}

func RestoreBackupSnapshot(snapshot BackupSnapshot, passphrase string, expected Revision) (CommitResult, error) {
	ciphertext, err := os.ReadFile(snapshot.Path)
	if err != nil {
		return CommitResult{}, fmt.Errorf("read backup snapshot: %w", err)
	}
	if _, err := DecryptVault(ciphertext, passphrase); err != nil {
		return CommitResult{}, err
	}

	return commitCiphertext(ciphertext, expected, false)
}

func readLatestBackupMarker(dir string) (string, error) {
	path := filepath.Join(dir, latestBackupMarkerName)
	state, err := validateBackupFile(path)
	if err != nil {
		if errors.Is(err, ErrInsecurePermissions) || errors.Is(err, ErrUnexpectedType) || errors.Is(err, ErrUnsafePath) {
			return "", err
		}
	}
	if state == PathMissing {
		return "", ErrBackupMissing
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read latest backup marker: %w", err)
	}
	return strings.TrimSpace(string(data)), nil
}

func parseBackupSnapshot(dir, name string) (BackupSnapshot, bool, error) {
	if strings.HasSuffix(name, backupSnapshotPendingExt) {
		return BackupSnapshot{}, false, nil
	}
	if !strings.HasPrefix(name, backupSnapshotPrefix) || !strings.HasSuffix(name, backupSnapshotSuffix) {
		return BackupSnapshot{}, false, nil
	}
	body := strings.TrimSuffix(strings.TrimPrefix(name, backupSnapshotPrefix), backupSnapshotSuffix)
	parts := strings.Split(body, "-")
	if len(parts) != 2 {
		return BackupSnapshot{}, false, nil
	}
	if parts[1] != backupSnapshotKindPre && parts[1] != backupSnapshotKindPost {
		return BackupSnapshot{}, false, nil
	}
	createdAt, err := time.Parse(backupTimestampLayout, parts[0])
	if err != nil {
		return BackupSnapshot{}, false, fmt.Errorf("parse backup snapshot timestamp %q: %w", name, err)
	}
	path := filepath.Join(dir, name)
	state, err := validateBackupFile(path)
	if err != nil {
		return BackupSnapshot{}, false, err
	}
	if state != PathValid {
		return BackupSnapshot{}, false, fmt.Errorf("%w: backup snapshot %s is not valid", ErrUnsafePath, path)
	}

	return BackupSnapshot{
		Name:      name,
		Path:      path,
		Kind:      parts[1],
		CreatedAt: createdAt,
	}, true, nil
}

func pruneBackupSnapshots(dir string, keep int) error {
	if keep < 1 {
		return fmt.Errorf("backup retention must be at least 1")
	}
	snapshots, err := ListBackupSnapshots()
	if err != nil {
		return err
	}
	if len(snapshots) <= keep {
		return nil
	}
	for _, snapshot := range snapshots[keep:] {
		if err := os.Remove(snapshot.Path); err != nil {
			return fmt.Errorf("remove old backup snapshot: %w", err)
		}
	}
	if err := syncDirectory(dir); err != nil {
		return err
	}

	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open vault directory for sync: %w", err)
	}
	defer dir.Close()

	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync vault directory: %w", err)
	}

	return nil
}
