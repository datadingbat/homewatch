# Read-only report from another Linux machine

The `remote_reports` check reads another machine's pending updates, reboot
flag and failed services over SSH, with a key that can run exactly one fixed
command and nothing else.

1. On the homewatch machine:

       ssh-keygen -t ed25519 -N '' -C 'homewatch report' -f ~/.ssh/homewatch_report

2. On the other machine, append ONE line to `~/.ssh/authorized_keys`
   (replace HOMEWATCH_IP with the homewatch machine's LAN IP and the key with
   the contents of `~/.ssh/homewatch_report.pub`):

       restrict,from="HOMEWATCH_IP",command="echo ===UPGRADABLE; apt list --upgradable 2>/dev/null; echo ===REBOOT; test -f /var/run/reboot-required && echo REBOOT; echo ===FAILED; systemctl --failed --no-legend --plain; echo ===END" ssh-ed25519 AAAA... homewatch report

   `restrict` turns off forwarding, PTYs and agent access; `command=` means
   whatever the client asks for, only that command runs; `from=` refuses the
   key from anywhere else.

3. In config.toml:

       [[sentry.remote_report]]
       host = "media-pc"
       ssh = "you@192.168.1.30"
       key = "~/.ssh/homewatch_report"

   and add "remote_reports" to `sentry.checks`.
