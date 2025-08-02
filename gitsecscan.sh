#!/bin/bash

# GitSecScan - Enhanced Security Scanner
# Usage: ./gitsecscan.sh [OPTIONS] [URL|REPO|FILE]

set -euo pipefail

# Configuration
VERSION="2.0.0"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMP_DIR="${SCRIPT_DIR}/.temp"
OUTPUT_DIR="${SCRIPT_DIR}/reports"

# Enhanced security patterns
PATTERNS=(
    "eval\s*\("
    "base64_decode\s*\("
    "exec\s*\("
    "shell_exec\s*\("
    "system\s*\("
    "passthru\s*\("
    "curl_exec\s*\("
    "file_get_contents.*http"
    "\$_GET\[.*\]\s*\("
    "\$_POST\[.*\]\s*\("
    "assert\s*\("
    "preg_replace.*/e"
    "create_function\s*\("
    "unserialize\s*\("
    "\$\$"
    "backtick`
    "shell_exec"
    "proc_open"
    "popen"
    "expect://"
    "php://input"
    "data://text"
)

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Initialize
init() {
    mkdir -p "$TEMP_DIR" "$OUTPUT_DIR"
    trap cleanup EXIT
}

# Cleanup temp files
cleanup() {
    rm -rf "$TEMP_DIR"
}

# Help message
show_help() {
    cat << EOF
GitSecScan v${VERSION} - Enhanced Security Scanner

USAGE:
    $0 [OPTIONS] [TARGET]

TARGETS:
    URL         Scan a single file from URL
    REPO        Scan a GitHub repository (format: owner/repo)
    FILE        Scan local file or directory

OPTIONS:
    -h, --help          Show this help message
    -v, --verbose       Enable verbose output
    -q, --quiet         Suppress non-error output
    -o, --output FILE   Save report to file
    -f, --format FMT    Output format: text|json|csv (default: text)
    -p, --patterns FILE Custom patterns file
    -d, --depth NUM     Scan depth for repos (default: 3)
    -i, --include EXT   Include file extensions (comma-separated)
    -e, --exclude EXT   Exclude file extensions (comma-separated)
    --no-color          Disable colored output

EXAMPLES:
    $0 https://raw.githubusercontent.com/user/repo/main/file.js
    $0 facebook/react
    $0 ./src/
    $0 -f json -o report.json https://example.com/script.php
    $0 -d 2 -i js,php,py user/repo

EOF
}

# Logging functions
log() {
    [[ -z ${QUIET:-} ]] && echo -e "${BLUE}[INFO]${NC} $1"
}

warn() {
    [[ -z ${QUIET:-} ]] && echo -e "${YELLOW}[WARN]${NC} $1" >&2
}

error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

success() {
    [[ -z ${QUIET:-} ]] && echo -e "${GREEN}[SUCCESS]${NC} $1"
}

# Progress indicator
progress() {
    [[ -z ${QUIET:-} ]] && echo -n "."
}

# Check if URL is valid
is_url() {
    [[ $1 =~ ^https?:// ]]
}

# Check if GitHub repo format
is_repo() {
    [[ $1 =~ ^[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$ ]]
}

# Download file from URL
download_file() {
    local url=$1
    local output=$2
    
    if command -v curl >/dev/null 2>&1; then
        curl -sSfL "$url" -o "$output" || return 1
    elif command -v wget >/dev/null 2>&1; then
        wget -q "$url" -O "$output" || return 1
    else
        error "curl or wget is required"
        return 1
    fi
}

# Get files from GitHub repo
get_repo_files() {
    local repo=$1
    local depth=${2:-3}
    local api_url="https://api.github.com/repos/${repo}/git/trees/main?recursive=${depth}"
    
    log "Fetching repository structure for $repo"
    
    local response
    if command -v curl >/dev/null 2>&1; then
        response=$(curl -sSfL "$api_url" || echo "")
    else
        response=$(wget -qO- "$api_url" || echo "")
    fi
    
    if [[ -z "$response" ]]; then
        # Try master branch if main fails
        api_url="https://api.github.com/repos/${repo}/git/trees/master?recursive=${depth}"
        if command -v curl >/dev/null 2>&1; then
            response=$(curl -sSfL "$api_url" || echo "")
        else
            response=$(wget -qO- "$api_url" || echo "")
        fi
    fi
    
    if [[ -z "$response" ]]; then
        error "Failed to fetch repository: $repo"
        return 1
    fi
    
    echo "$response" | grep -o '"download_url": *"[^"]*"' | cut -d'"' -f4
}

# Scan file for security patterns
scan_file() {
    local file=$1
    local filename=$(basename "$file")
    local issues=()
    
    [[ -n ${VERBOSE:-} ]] && log "Scanning: $filename"
    
    local line_num=0
    while IFS= read -r line; do
        ((line_num++))
        
        for pattern in "${PATTERNS[@]}"; do
            if [[ $line =~ $pattern ]]; then
                issues+=("$line_num:$pattern")
            fi
        done
    done < "$file"
    
    if [[ ${#issues[@]} -gt 0 ]]; then
        echo -e "${RED}⚠ SECURITY ISSUES${NC} in $filename"
        for issue in "${issues[@]}"; do
            IFS=':' read -r line_num pattern <<< "$issue"
            echo "  Line $line_num: Potential security issue with pattern '$pattern'"
        done
        return 1
    else
        [[ -n ${VERBOSE:-} ]] && success "No issues found in $filename"
        return 0
    fi
}

# Generate report
generate_report() {
    local target=$1
    local format=${FORMAT:-text}
    local output_file=${OUTPUT:-}
    
    case $format in
        json)
            if [[ -n $output_file ]]; then
                echo "{\"scan\":{\"target\":\"$target\",\"timestamp\":\"$(date -Iseconds)\",\"results\":[]}}" > "$output_file"
            fi
            ;;
        csv)
            if [[ -n $output_file ]]; then
                echo "file,line,pattern,severity" > "$output_file"
            fi
            ;;
        *)
            if [[ -n $output_file ]]; then
                echo "GitSecScan Report - $(date)" > "$output_file"
                echo "Target: $target" >> "$output_file"
                echo "========================" >> "$output_file"
            fi
            ;;
    esac
}

# Main scanning function
main() {
    init
    
    local target=${1:-}
    local total_files=0
    local issues_found=0
    
    if [[ -z $target ]]; then
        error "No target specified. Use -h for help."
        exit 1
    fi
    
    log "Starting security scan..."
    
    if is_url "$target"; then
        # Single URL scan
        local filename=$(basename "$target")
        local temp_file="$TEMP_DIR/$filename"
        
        if download_file "$target" "$temp_file"; then
            ((total_files++))
            if ! scan_file "$temp_file"; then
                ((issues_found++))
            fi
        else
            error "Failed to download: $target"
            exit 1
        fi
        
    elif is_repo "$target"; then
        # GitHub repository scan
        local files
        files=$(get_repo_files "$target" "${DEPTH:-3}")
        
        if [[ -z "$files" ]]; then
            error "No files found in repository: $target"
            exit 1
        fi
        
        local file_count=0
        while IFS= read -r file_url; do
            [[ -z "$file_url" ]] && continue
            
            local filename=$(basename "$file_url")
            local extension="${filename##*.}"
            
            # Skip binary files and unwanted extensions
            case "$extension" in
                jpg|jpeg|png|gif|ico|pdf|zip|tar|gz|exe|dll|so|bin)
                    continue
                    ;;
            esac
            
            # Check include/exclude filters
            if [[ -n ${INCLUDE:-} ]]; then
                [[ ",${INCLUDE}," != *",${extension},"* ]] && continue
            fi
            
            if [[ -n ${EXCLUDE:-} ]]; then
                [[ ",${EXCLUDE}," == *",${extension},"* ]] && continue
            fi
            
            local temp_file="$TEMP_DIR/$filename"
            
            if download_file "$file_url" "$temp_file"; then
                ((total_files++))
                progress
                if ! scan_file "$temp_file"; then
                    ((issues_found++))
                fi
            fi
            
            ((file_count++))
            [[ -n ${VERBOSE:-} ]] && [[ $((file_count % 10)) -eq 0 ]] && echo
            
        done <<< "$files"
        
    elif [[ -e "$target" ]]; then
        # Local file/directory scan
        if [[ -f "$target" ]]; then
            ((total_files++))
            if ! scan_file "$target"; then
                ((issues_found++))
            fi
        elif [[ -d "$target" ]]; then
            find "$target" -type f -name "*.php" -o -name "*.js" -o -name "*.py" -o -name "*.sh" | while IFS= read -r file; do
                [[ -z "$file" ]] && continue
                
                local extension="${file##*.}"
                
                # Apply filters
                if [[ -n ${INCLUDE:-} ]]; then
                    [[ ",${INCLUDE}," != *",${extension},"* ]] && continue
                fi
                
                if [[ -n ${EXCLUDE:-} ]]; then
                    [[ ",${EXCLUDE}," == *",${extension},"* ]] && continue
                fi
                
                ((total_files++))
                progress
                if ! scan_file "$file"; then
                    ((issues_found++))
                fi
            done
        fi
    else
        error "Invalid target: $target"
        exit 1
    fi
    
    # Summary
    [[ -z ${QUIET:-} ]] && echo
    log "Scan complete!"
    echo "Total files scanned: $total_files"
    echo "Security issues found: $issues_found"
    
    if [[ $issues_found -gt 0 ]]; then
        echo -e "${RED}⚠ SECURITY REVIEW NEEDED${NC}"
        exit 1
    else
        success "No security issues detected!"
        exit 0
    fi
}

# Parse command line arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        -h|--help)
            show_help
            exit 0
            ;;
        -v|--verbose)
            VERBOSE=1
            shift
            ;;
        -q|--quiet)
            QUIET=1
            shift
            ;;
        -o|--output)
            OUTPUT="$2"
            shift 2
            ;;
        -f|--format)
            FORMAT="$2"
            shift 2
            ;;
        -d|--depth)
            DEPTH="$2"
            shift 2
            ;;
        -i|--include)
            INCLUDE="$2"
            shift 2
            ;;
        -e|--exclude)
            EXCLUDE="$2"
            shift 2
            ;;
        -p|--patterns)
            PATTERNS_FILE="$2"
            shift 2
            ;;
        --no-color)
            RED=''
            GREEN=''
            YELLOW=''
            BLUE=''
            NC=''
            shift
            ;;
        -*)
            error "Unknown option: $1"
            show_help
            exit 1
            ;;
        *)
            TARGET="$1"
            shift
            ;;
    esac
done

# Run main function
main "${TARGET:-}"