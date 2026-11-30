# Rejoins the wrapped cells of cdxgen's debug activity table: one line per activity,
# tab-separated: identifier, type, activity, target, outcome, and the text beside it.
function trim(s) { gsub(/^ +| +$/, "", s); return s }
function flush() { if (id != "") print id "\t" type "\t" act "\t" tgt "\t" st "\t" why; id = "" }
/^\| ACT-[0-9]+/ { flush(); id = trim($2); type = trim($3); act = trim($5); tgt = trim($6); st = trim($7); why = ""; next }
/^\+-/ { flush(); next }
id != "" && /^\|/ { tgt = tgt trim($6); why = why trim($7) }
END { flush() }
