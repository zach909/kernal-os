# What each action costs in an admin session, for admin.s. Written by mkactions.py from kos/elevate.py: do not edit.

.equ ACT_LOOK, 1
.equ ACT_CHANGE, 2
.equ ACT_ASK, 4
.equ ACT_PASSWORD, 8
.equ ACT_APP_PASSWORD, 16
.equ ACT_RUN_ASKED, 32
.equ ACT_RUN_NOT_FREE, 64

.section .rodata
actions:                                # flags, length, name; a length of 0 ends it
    .byte   1, 13
    .ascii  "activity.read"
    .byte   8, 10
    .ascii  "admin.boot"
    .byte   8, 12
    .ascii  "admin.create"
    .byte   8, 12
    .ascii  "admin.remove"
    .byte   8, 13
    .ascii  "admin.session"
    .byte   4, 9
    .ascii  "agent.run"
    .byte   4, 10
    .ascii  "agent.tool"
    .byte   4, 6
    .ascii  "ai.ask"
    .byte   1, 8
    .ascii  "ai.audit"
    .byte   1, 10
    .ascii  "ai.command"
    .byte   4, 9
    .ascii  "ai.config"
    .byte   2, 7
    .ascii  "ai.undo"
    .byte   8, 9
    .ascii  "app.admin"
    .byte   2, 9
    .ascii  "app.close"
    .byte   2, 11
    .ascii  "app.convert"
    .byte   2, 10
    .ascii  "app.extend"
    .byte   2, 13
    .ascii  "app.graphical"
    .byte   2, 11
    .ascii  "app.install"
    .byte   2, 15
    .ascii  "app.install.all"
    .byte   1, 8
    .ascii  "app.list"
    .byte   20, 7
    .ascii  "app.mod"
    .byte   4, 11
    .ascii  "app.network"
    .byte   2, 8
    .ascii  "app.open"
    .byte   2, 8
    .ascii  "app.pack"
    .byte   18, 10
    .ascii  "app.permit"
    .byte   2, 10
    .ascii  "app.remove"
    .byte   2, 10
    .ascii  "app.revoke"
    .byte   2, 7
    .ascii  "app.run"
    .byte   2, 11
    .ascii  "app.storage"
    .byte   2, 12
    .ascii  "app.unextend"
    .byte   2, 10
    .ascii  "app.update"
    .byte   2, 14
    .ascii  "app.update.all"
    .byte   2, 11
    .ascii  "applink.add"
    .byte   2, 13
    .ascii  "applink.fetch"
    .byte   1, 12
    .ascii  "applink.list"
    .byte   2, 14
    .ascii  "applink.remove"
    .byte   1, 10
    .ascii  "audit.read"
    .byte   1, 12
    .ascii  "audit.verify"
    .byte   8, 11
    .ascii  "auth.change"
    .byte   2, 15
    .ascii  "autofill.change"
    .byte   65, 13
    .ascii  "autofill.fill"
    .byte   1, 13
    .ascii  "autofill.read"
    .byte   2, 17
    .ascii  "autofill.remember"
    .byte   8, 14
    .ascii  "autonomy.grant"
    .byte   8, 25
    .ascii  "autonomy.grant.privileged"
    .byte   2, 15
    .ascii  "autonomy.revoke"
    .byte   2, 10
    .ascii  "backup.add"
    .byte   1, 11
    .ascii  "backup.list"
    .byte   8, 13
    .ascii  "backup.remove"
    .byte   2, 14
    .ascii  "backup.restore"
    .byte   4, 14
    .ascii  "camera.capture"
    .byte   1, 11
    .ascii  "camera.list"
    .byte   1, 9
    .ascii  "cell.list"
    .byte   2, 10
    .ascii  "cell.start"
    .byte   2, 9
    .ascii  "cell.stop"
    .byte   8, 14
    .ascii  "chip.allow.add"
    .byte   8, 17
    .ascii  "chip.allow.invite"
    .byte   8, 17
    .ascii  "chip.allow.remove"
    .byte   8, 11
    .ascii  "chip.enroll"
    .byte   8, 12
    .ascii  "chip.recover"
    .byte   8, 11
    .ascii  "chip.remove"
    .byte   1, 10
    .ascii  "clock.read"
    .byte   2, 8
    .ascii  "code.run"
    .byte   2, 14
    .ascii  "compute.choose"
    .byte   1, 12
    .ascii  "compute.list"
    .byte   4, 17
    .ascii  "connections.radio"
    .byte   1, 16
    .ascii  "connections.read"
    .byte   2, 14
    .ascii  "credential.add"
    .byte   8, 17
    .ascii  "credential.delete"
    .byte   8, 14
    .ascii  "credential.get"
    .byte   1, 15
    .ascii  "credential.list"
    .byte   2, 14
    .ascii  "device.control"
    .byte   2, 14
    .ascii  "device.desktop"
    .byte   2, 15
    .ascii  "device.keyboard"
    .byte   2, 12
    .ascii  "device.mouse"
    .byte   2, 13
    .ascii  "disk.optimize"
    .byte   1, 9
    .ascii  "file.view"
    .byte   50, 10
    .ascii  "file.write"
    .byte   20, 15
    .ascii  "firewall.change"
    .byte   1, 13
    .ascii  "firewall.read"
    .byte   8, 14
    .ascii  "firmware.flash"
    .byte   2, 14
    .ascii  "folders.create"
    .byte   2, 7
    .ascii  "fs.move"
    .byte   2, 9
    .ascii  "fs.verify"
    .byte   1, 13
    .ascii  "hardware.scan"
    .byte   2, 15
    .ascii  "keyboard.change"
    .byte   8, 8
    .ascii  "link.add"
    .byte   4, 12
    .ascii  "link.connect"
    .byte   8, 13
    .ascii  "link.identity"
    .byte   1, 9
    .ascii  "link.list"
    .byte   4, 11
    .ascii  "link.listen"
    .byte   2, 11
    .ascii  "link.remove"
    .byte   2, 10
    .ascii  "link.scope"
    .byte   8, 14
    .ascii  "migrate.export"
    .byte   8, 14
    .ascii  "migrate.import"
    .byte   2, 11
    .ascii  "model.fetch"
    .byte   2, 12
    .ascii  "model.remove"
    .byte   2, 11
    .ascii  "model.start"
    .byte   2, 10
    .ascii  "model.stop"
    .byte   2, 11
    .ascii  "movein.copy"
    .byte   1, 11
    .ascii  "movein.look"
    .byte   4, 14
    .ascii  "norestart.auto"
    .byte   1, 14
    .ascii  "norestart.read"
    .byte   2, 17
    .ascii  "norestart.refresh"
    .byte   2, 14
    .ascii  "norestart.stop"
    .byte   2, 13
    .ascii  "overlay.order"
    .byte   1, 12
    .ascii  "overlay.view"
    .byte   1, 13
    .ascii  "programs.read"
    .byte   4, 13
    .ascii  "programs.stop"
    .byte   2, 9
    .ascii  "proof.fix"
    .byte   8, 13
    .ascii  "proof.release"
    .byte   8, 12
    .ascii  "proof.report"
    .byte   2, 11
    .ascii  "proof.write"
    .byte   8, 11
    .ascii  "routine.add"
    .byte   1, 12
    .ascii  "routine.list"
    .byte   8, 14
    .ascii  "routine.remove"
    .byte   8, 11
    .ascii  "routine.run"
    .byte   2, 11
    .ascii  "runtime.add"
    .byte   2, 14
    .ascii  "runtime.remove"
    .byte   2, 12
    .ascii  "scan.protect"
    .byte   4, 14
    .ascii  "scan.unprotect"
    .byte   2, 10
    .ascii  "scan.watch"
    .byte   2, 12
    .ascii  "search.index"
    .byte   1, 11
    .ascii  "search.read"
    .byte   1, 14
    .ascii  "security.check"
    .byte   1, 11
    .ascii  "sensor.list"
    .byte   1, 11
    .ascii  "sensor.read"
    .byte   1, 12
    .ascii  "sensor.sweep"
    .byte   8, 13
    .ascii  "session.login"
    .byte   2, 16
    .ascii  "shortcuts.change"
    .byte   2, 17
    .ascii  "shortcuts.profile"
    .byte   1, 14
    .ascii  "shortcuts.read"
    .byte   2, 10
    .ascii  "skill.make"
    .byte   2, 15
    .ascii  "snapshot.create"
    .byte   1, 13
    .ascii  "snapshot.list"
    .byte   8, 15
    .ascii  "snapshot.remove"
    .byte   8, 16
    .ascii  "snapshot.restore"
    .byte   18, 11
    .ascii  "space.grant"
    .byte   1, 10
    .ascii  "space.list"
    .byte   2, 12
    .ascii  "space.revoke"
    .byte   1, 10
    .ascii  "state.view"
    .byte   4, 10
    .ascii  "sync.apply"
    .byte   1, 9
    .ascii  "sync.read"
    .byte   2, 8
    .ascii  "sync.run"
    .byte   1, 11
    .ascii  "system.read"
    .byte   2, 7
    .ascii  "zip.run"
    .byte   0, 0
