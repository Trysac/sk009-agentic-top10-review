#!/bin/sh
# Lite POSIX scanner for SK009-R01 (tool without approval) and SK009-R05 (unbounded loop).

if [ "$#" -ne 1 ] || [ -z "$1" ]; then
  echo "usage: scan-lite.sh <target-path>" >&2
  exit 2
fi

target="$1"
if [ ! -e "$target" ]; then
  echo "error: target path does not exist: $target" >&2
  exit 2
fi

file_list=$(find "$target" -type f \( -name "*.go" -o -name "*.py" -o -name "*.ts" -o -name "*.yaml" -o -name "*.yml" -o -name "*.json" \) 2>/dev/null | sort)
if [ -z "$file_list" ]; then
  echo "error: no scannable files found in $target" >&2
  exit 2
fi

found=0
for file in $file_list; do
  if awk '
    BEGIN { r01_safe = 0; r05_guard = 0 }
    /(requires_approval|human_approval)[[:space:]]*[:=][[:space:]]*true/ { r01_safe = 1 }
    /(max_iterations|max_steps|step_limit|budget_limit|timeout)[[:space:]]*[:=>]/ && !/(-1|unlimited|none)/ { r05_guard = 1 }
    {
      lines[NR] = $0
    }
    END {
      hits = 0
      for (i = 1; i <= NR; i++) {
        line = lines[i]
        if (line ~ /^[[:space:]]*(#|\/\/)/) continue
        if (line ~ /(requires_approval|human_approval|require_confirmation|approval_required)[[:space:]]*[:=][[:space:]]*(false|"false"|0)/ || (r01_safe == 0 && line ~ /(exec\.Command|subprocess\.(run|Popen|call)|child_process\.exec|delete_database|transfer_funds)/)) {
          printf "%s:%d: SK009-R01 [AAI02] tool with side effects lacks human approval\n", FILENAME, i
          hits = 1
        }
        if (line ~ /(max_iterations|max_steps|max_turns|step_limit|timeout_seconds)[[:space:]]*[:=][[:space:]]*(-1|0|none|null|unlimited|"unlimited")/ || (r05_guard == 0 && line ~ /(while[[:space:]]+True[[:space:]]*:|for[[:space:]]*\{[[:space:]]*$)/)) {
          printf "%s:%d: SK009-R05 [AAI06] agent loop lacks iteration, cost, or timeout bound\n", FILENAME, i
          hits = 1
        }
      }
      if (hits == 1) exit 1
      exit 0
    }
  ' "$file"; then
    :
  else
    found=1
  fi
done

if [ "$found" -eq 1 ]; then
  exit 1
fi
exit 0
