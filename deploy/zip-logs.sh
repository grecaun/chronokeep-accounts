#! /bin/bash
# Archives last month's logs into one .tar.gz and removes them. Root's crontab runs it at
# 04:00 on the 1st of each month from /chronokeep/accounts/.

CURMONTH=$(date +%m)
CURYEAR=$(date +%Y)
MONTH=$(expr $CURMONTH - 1)

if test $MONTH -lt 1; then
    MONTH="12"
    CURYEAR=$(expr $CURYEAR - 1)
elif test $MONTH -lt 10; then
    MONTH="0"$MONTH
fi
DIR=/chronokeep/accounts/logs/
FILESTART=$CURYEAR-$MONTH
TAPE=$FILESTART-logs.tar

echo "Creating a tape archive of the previous month."
tar -cf $DIR$TAPE $DIR$FILESTART-*.log
echo "Gziping tape archive."
gzip $DIR$TAPE
echo "Removing all old archives."
rm $DIR$FILESTART-*.log
echo "Done!"