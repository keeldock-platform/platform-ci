set -eu
javac -d "$TMPDIR/classes" ZzmarkerCheck.java
java -cp "$TMPDIR/classes" ZzmarkerCheck
