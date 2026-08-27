$task = 'echo AEGIS_TEST_START; curl -v -m 8 -o /dev/null https://example.com; echo example.com_exit=$?; curl -v -m 8 -o /dev/null https://api.github.com; echo api.github.com_exit=$?; echo AEGIS_TEST_DONE; poweroff -f'

$argsArray = @(
  "--kernel","vmlinux",
  "--disk","alpine/alpine-root-rw.img",
  "--network",
  "--allow-host","api.github.com",
  "--exec","/bin/sh",
  "--arg","-c",
  "--arg",$task
)

& .\target\debug\krun-bin.exe @argsArray > egress_test_out.log 2> egress_test_err.log
