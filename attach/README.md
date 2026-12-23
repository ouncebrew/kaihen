# attach

kaiHEN's attach module, `build/subsdk`. The release installs it as
`sdmc:/kaihen/bin/attach/subsdk`, and LayeredFS adds it to the code of every
64-bit game, Switch 2 or Switch 1, as one more `subsdk` while
`[modules] attach` is on (`../hen/README.md`). It is on by default: Status
Monitor's frame rate and plugins that reach the running game, such as a cheat
engine, need it; `attach = 0` turns it off for every game or for one.

rtld runs the module's initializer before the game's `main`. It opens
`ldr:ro` and sends `KaihenRoCommand_AttachProcess` with the game's process
handle. RO holds the handle while the session is open, which is for as long
as the game runs, so plugins find the game through `ro:dmnt`'s
`GetApplicationProcess` (`../libkaihen/PLUGINS.md`). The session is not the
game's NRO context, so the game can still use `nn::ro`.

A process can hold one connection to the `sm:` port at a time, and the
game's SDK already holds it. The module therefore gets `ldr:ro` through the
SDK's own `nn::sm::Initialize`, `nn::sm::GetServiceHandle` and
`nn::sm::Finalize`, which rtld binds when it relocates the module. They are
weak imports: a game whose SDK lacks them starts without the module's work.

On Switch 2, Loader loads `subsdk0`, `subsdk1` and so on up to the first
missing one, so LayeredFS puts the module in the next free slot.

The module is linked as a shared object without startup files
(`attach.ld`, `source/crt0.s`): MOD0 at the start, `kaihenAttachInit` as its
`DT_INIT`, and no symbols of its own visible to the game.

## Core load

The module does not measure the game's cores. A plugin with
`"multicore": true` in its `toolbox.json` runs on cores 0-7
(`../libkaihen/PLUGINS.md`) and reads each core's idle ticks itself.

## Frame rate

The module also counts the game's frame rate (`source/fps.c`). The release
installs the same file as `subsdk_fps` beside `subsdk`, so that a tool that
copies its own module over `subsdk` can put this one back.

The watchers keep x18 (the platform's register) and every argument register as
they came, and tail-call the real function.

At the module's initializer, after rtld bound every module, the game's
modules are read from their dynamic sections. The first one that defines the
SDK's window present (`nn::gs::sdk::PresentNativeWindowBuffer`, else
`nn::vi`'s `LayerNativeWindow::PresentBuffer`), which the graphics driver
calls once per picture, has every link to it (a `JUMP_SLOT`, `GLOB_DAT` or
`ABS64` relocation's slot, in a module's read-write data) pointed at a
watcher that notes the picture and calls the real function. Each window is
counted apart (up to four); the frame rate is the window that shows the most.
Only when there are no such links, two fallbacks: the links to
`nvnBootstrapLoader`, whose present functions are handed out watched, and
the SDK's own function-pointer variables for those functions. The SDK fills
the variables only when its graphics starts, so a game that has them gets one
thread, at the game's lowest priority, that checks them every 50 ms. No other
game gets a thread. The real functions are the modules' defined symbols; a
module whose header or tables don't check out is left alone.

The count is published in `kaihenFps`, the first object in the module's data
(`attach.ld`; `source/fps.h`, `KaihenFps`, magic `HKFPS001`, version 2):
`status` (linked 0x1, asked 0x2, counting 0x4, no loader 0x8, variable 0x10,
window present 0x20), `seq` (odd while written), the modules read and links
changed, `fps` (pictures in the last whole second), `frames`, `last_tick`,
the last ten frame times in system ticks, and the windows with each one's
count. Status Monitor finds the block through `ro:dmnt` by its magic, only
reads it, and shows it as it shows SaltyNX's NX-FPS (no resolutions).

Homebrew runs in hbloader's process instead of a game's, so the module is not
there. kaiHEN's hbloader keeps a block of the same layout
(`release/patches/hbloader-frame-counter.patch`, applied to the pinned
nx-hbloader by `release/Makefile`; status 0x400 when the program counts). Its
block sits in hbloader's data a little after the start of the region (its
linker puts `.init_array` and the like first), so a reader searches the start
of each writable code region when no region begins with the block.

Earlier versions put a core load block (`HKCPULD1`) first and this block 0x100
after it. A reader that looks for `HKFPS001` itself finds the block in both.
