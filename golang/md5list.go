package main

import (
	"bufio"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const minFileSize = 2

type Stats struct {
	Added   int
	Skipped int
	Errors  int
}

func usage() {
	fmt.Fprintf(os.Stderr, `md5list - Generate an MD5 file inventory

Usage:
  md5list <source> <target>

Arguments:
  source    Directory or text file containing file paths
  target    Output file (created or appended)

Output format:
  md5|relative_filepath|length

Features:
  - Recursively scans directories
  - Processes files larger than 1 byte
  - Stores relative file paths
  - Uses "/" as path separator on all platforms
  - Skips files already listed in the target
  - Appends new entries without overwriting existing ones
  - Calculates MD5 hashes using streaming I/O
  - Does not follow symbolic links during directory scans

Examples:
  md5list /data/files /data/md5list.txt
  md5list source.txt target.txt
  md5list ./documents ./checksums.txt

Options:
  -h, --help    Show this help message

Notes:
  - Source text files must contain one path per line.
  - Relative paths in source text files are resolved
    relative to the source text file directory.
  - Directories in source text files are scanned recursively.
  - Output paths are relative to the source directory.
  - For source lists, output paths are relative to the
    directory containing the source list.
  - Existing target entries are identified by relative path.
  - Changed files are not reprocessed automatically.
  - Use a separate target for each source base directory.
`)
}

func normalizePath(path string) (string, error) {
	return filepath.Abs(filepath.Clean(path))
}

func relativePath(baseDir, path string) (string, error) {
	rel, err := filepath.Rel(baseDir, path)
	if err != nil {
		return "", err
	}

	return filepath.ToSlash(filepath.Clean(rel)), nil
}

func loadExisting(target string) (map[string]bool, error) {
	known := make(map[string]bool)

	file, err := os.Open(target)
	if errors.Is(err, os.ErrNotExist) {
		return known, nil
	}
	if err != nil {
		return nil, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)

	for scanner.Scan() {
		line := scanner.Text()

		// Split from the right to allow "|" in file paths.
		last := strings.LastIndex(line, "|")
		if last < 0 {
			continue
		}

		// Validate the length field.
		if _, err := strconv.ParseInt(
			line[last+1:], 10, 64,
		); err != nil {
			continue
		}

		remaining := line[:last]
		first := strings.Index(remaining, "|")
		if first < 0 {
			continue
		}

		hash := remaining[:first]
		path := remaining[first+1:]

		if len(hash) != 32 || path == "" {
			continue
		}

		if _, err := hex.DecodeString(hash); err != nil {
			continue
		}

		// Normalize separators for cross-platform compatibility.
		path = filepath.ToSlash(filepath.Clean(
			filepath.FromSlash(path),
		))

		known[path] = true
	}

	return known, scanner.Err()
}

func calculateMD5(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()

	hash := md5.New()

	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}

	return hex.EncodeToString(hash.Sum(nil)), nil
}

func processFile(
	path string,
	baseDir string,
	writer *bufio.Writer,
	known map[string]bool,
	target string,
	stats *Stats,
) {
	absolute, err := normalizePath(path)
	if err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: %s: %v\n", path, err)
		return
	}

	// Never process the output file itself.
	if absolute == target {
		stats.Skipped++
		return
	}

	rel, err := relativePath(baseDir, absolute)
	if err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: %s: %v\n", absolute, err)
		return
	}

	// Skip files already present in the target.
	if known[rel] {
		stats.Skipped++
		return
	}

	info, err := os.Stat(absolute)
	if err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: %s: %v\n", absolute, err)
		return
	}

	if !info.Mode().IsRegular() {
		stats.Skipped++
		return
	}

	if info.Size() < minFileSize {
		stats.Skipped++
		return
	}

	// Reject paths containing line breaks.
	if strings.ContainsAny(rel, "\r\n") {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: Unsupported newline in path: %q\n", rel)
		return
	}

	hash, err := calculateMD5(absolute)
	if err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: %s: %v\n", absolute, err)
		return
	}

	line := fmt.Sprintf(
		"%s|%s|%d\n",
		hash,
		rel,
		info.Size(),
	)

	if _, err := writer.WriteString(line); err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: Writing output: %v\n", err)
		return
	}

	// Flush each entry so completed work survives interruptions.
	if err := writer.Flush(); err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: Flushing output: %v\n", err)
		return
	}

	known[rel] = true
	stats.Added++

	fmt.Printf("ADDED: %s\n", rel)
}

func scanDirectory(
	directory string,
	baseDir string,
	writer *bufio.Writer,
	known map[string]bool,
	target string,
	stats *Stats,
) {
	err := filepath.WalkDir(
		directory,
		func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				stats.Errors++
				fmt.Fprintf(os.Stderr,
					"ERROR: %s: %v\n", path, walkErr)
				return nil
			}

			if entry.IsDir() {
				return nil
			}

			// Skip symbolic links.
			if entry.Type()&os.ModeSymlink != 0 {
				stats.Skipped++
				return nil
			}

			processFile(
				path,
				baseDir,
				writer,
				known,
				target,
				stats,
			)

			return nil
		},
	)

	if err != nil {
		stats.Errors++
		fmt.Fprintf(os.Stderr,
			"ERROR: %v\n", err)
	}
}

func scanList(
	source string,
	writer *bufio.Writer,
	known map[string]bool,
	target string,
	stats *Stats,
) error {
	file, err := os.Open(source)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 10*1024*1024)

	// Use the source list directory as the common base.
	baseDir := filepath.Dir(source)

	for scanner.Scan() {
		path := strings.TrimSpace(scanner.Text())

		if path == "" || strings.HasPrefix(path, "#") {
			continue
		}

		if !filepath.IsAbs(path) {
			path = filepath.Join(baseDir, path)
		}

		info, err := os.Stat(path)
		if err != nil {
			stats.Errors++
			fmt.Fprintf(os.Stderr,
				"ERROR: %s: %v\n", path, err)
			continue
		}

		if info.IsDir() {
			scanDirectory(
				path,
				baseDir,
				writer,
				known,
				target,
				stats,
			)
		} else {
			processFile(
				path,
				baseDir,
				writer,
				known,
				target,
				stats,
			)
		}
	}

	return scanner.Err()
}

func run(source, target string) error {
	source, err := normalizePath(source)
	if err != nil {
		return err
	}

	target, err = normalizePath(target)
	if err != nil {
		return err
	}

	info, err := os.Stat(source)
	if err != nil {
		return fmt.Errorf("invalid source: %w", err)
	}

	if source == target {
		return fmt.Errorf(
			"source and target must be different",
		)
	}

	known, err := loadExisting(target)
	if err != nil {
		return fmt.Errorf(
			"cannot load target: %w", err,
		)
	}

	output, err := os.OpenFile(
		target,
		os.O_CREATE|os.O_WRONLY|os.O_APPEND,
		0644,
	)
	if err != nil {
		return fmt.Errorf(
			"cannot open target: %w", err,
		)
	}
	defer output.Close()

	writer := bufio.NewWriter(output)
	stats := &Stats{}

	fmt.Printf("Source: %s\n", source)
	fmt.Printf("Target: %s\n", target)
	fmt.Printf("Known files: %d\n\n", len(known))

	if info.IsDir() {
		scanDirectory(
			source,
			source,
			writer,
			known,
			target,
			stats,
		)
	} else if info.Mode().IsRegular() {
		if err := scanList(
			source,
			writer,
			known,
			target,
			stats,
		); err != nil {
			return err
		}
	} else {
		return fmt.Errorf(
			"source must be a directory or regular text file",
		)
	}

	if err := writer.Flush(); err != nil {
		return err
	}

	if err := output.Sync(); err != nil {
		return err
	}

	fmt.Println("\nSummary:")
	fmt.Printf("  Added:   %d\n", stats.Added)
	fmt.Printf("  Skipped: %d\n", stats.Skipped)
	fmt.Printf("  Errors:  %d\n", stats.Errors)

	if stats.Errors > 0 {
		return fmt.Errorf(
			"completed with %d errors", stats.Errors,
		)
	}

	return nil
}

func main() {
	flag.Usage = usage
	flag.Parse()

	if flag.NArg() != 2 {
		usage()
		os.Exit(2)
	}

	if err := run(
		flag.Arg(0),
		flag.Arg(1),
	); err != nil {
		fmt.Fprintf(os.Stderr,
			"ERROR: %v\n", err)
		os.Exit(1)
	}
}

