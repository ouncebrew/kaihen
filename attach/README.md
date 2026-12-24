# attach

kaiHEN's attach module, `build/subsdk`. The release installs it as
`sdmc:/kaihen/bin/attach/subsdk`, and LayeredFS adds it to the code of every
64-bit game, Switch 2 or Switch 1, as one more `subsdk` while
`[modules] attach` is on (`../hen/README.md`). It is on by default: plugins
that reach the running game, such as a cheat engine, need it; `attach = 0`
turns it off for every game or for one.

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

The module does not measure the game's cores. A plugin may run on cores 0-7
(`../libkaihen/PLUGINS.md`) and reads each core's idle ticks itself.

## Plugins that run in games

A plugin with `"attach": true` in its `toolbox.json` is a module for games
instead of a program: LayeredFS adds its
`sdmc:/kaihen/plugins/<name>/<name>.nso` to every game that gets kaiHEN's
module, in the subsdk slots after it, in the order of the plugins' names, and
HEN does not start it. Each project keeps its module in its own folder, so
kaiHEN's own file and its updates stay out of it.

`flags/manual.flag` turns such a plugin off, as it does others, and
`attach = 0` turns all of them off. A change on SD applies when a game starts.

The module is an NSO linked like this one: 64-bit, MOD0 at the start, and a
`DT_INIT` that sets up its work and returns, because the game's `main` waits
for it. A game has ten `subsdk` slots for its own modules, its mod's,
kaiHEN's and the plugins'; those that find none free are left out. A file that
is not an NSO is left out as well.

A kaiHEN from before `attach` tries to start such a plugin as a
program, which can hold up startup: tell users which version it needs.

kaiHEN's module does not count the game's frame rate: that is a plugin's
work.

Homebrew runs in hbloader's process instead of a game's, so no module is
there. kaiHEN's hbloader keeps a frame rate block for it
(`release/patches/hbloader-frame-counter.patch`).
