#!/bin/sh
# busybox httpd runs this for a directory URL without an index.html, such as
# /cgi-bin/message/, where shoutrrr 0.25 publishes an ntfy topic behind a base path.
exec /www/cgi-bin/message
