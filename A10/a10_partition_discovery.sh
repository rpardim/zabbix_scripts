#!/usr/bin/expect -f


log_user 0
set timeout 20

set host [lindex $argv 0]
set user "user"
set pass "pass"

spawn ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null $user@$host

expect {
    "*assword:*" {
        send "$pass\r"
    }
    timeout {
        puts "{\"data\":[]}"
        exit 1
    }
}

expect "#"

send "show partition\r"

expect "#"

set output $expect_out(buffer)

set json {"data":[}

set first 1

foreach line [split $output "\n"] {
    if {[regexp {^([A-Za-z0-9_-]+)[[:space:]]+Yes} $line -> partname]} {

        if {!$first} {
            append json ","
        }

        append json "{\"{#PARTITION}\":\"$partname\"}"

        set first 0
    }
}

append json "]"
puts "{$json}"

send "exit\r"
send "exit\r"
expect {
    "*N/Y*" {
        send "y\r"
        exp_continue
    }
}
catch {expect eof}
