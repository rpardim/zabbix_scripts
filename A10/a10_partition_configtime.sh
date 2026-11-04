#!/usr/bin/expect -f

log_user 0
set timeout 20

set host [lindex $argv 0]
set partition [lindex $argv 1]

set user "user"
set pass "pass"

spawn ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null $user@$host

expect {
    "*assword:*" {
        send "$pass\r"
    }
    timeout {
        puts 0
        exit 1
    }
}

expect "#"

send "show run partition $partition | i Config\r"

expect "#"

set output $expect_out(buffer)

if {[regexp {Configuration last updated at ([^\r\n]+)} $output -> configdate]} {
    puts $configdate

} else {
    puts 0
}

send "exit\r"
send "exit\r"
expect {
    "*N/Y*" {
        send "y\r"
        exp_continue
    }
}
catch {expect eof}
