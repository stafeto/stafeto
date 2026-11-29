# The window manager `desk`

`desk` is the window manager of the desk image (`boot-desk.img`, `cargo xtask
desk-probe`). It is a statically linked C program on relibc, a process of POSIX
that holds the manager's mark (`<stafeto/manager.h>`, `docs/compositor.md`, "The
window manager"), and it draws with LVGL and FreeType (`docs/lvgl.md`). The
sources are in `ports/desk` and `apps/desk`.

## What it does

* **Frames.** Each window of a client gets a frame: a window of the manager's
  own, tied under the client's window with `stafeto_manager_link`, 4 points wider
  on each side and below it and 24 points above it (the bar). The service moves,
  raises, hides and shows the two as one in a single frame of its own, so a frame
  never lies apart from its window. The bar has the title and, at its right end,
  three buttons of 24 points: minimize, maximize and close. A window that has no title
  shows its application id.
* **No frame.** A window of the first revision (`<stafeto/display.h>`), a window
  too big to carry a frame below the panel (the whole screen, say) and a window
  whose frame the program could not make (the quota or the manager's eight
  windows ran out) are shown as they are.
* **Panel.** A strip of 24 points at the top. At its left end a launcher of 64 points for
  each program of the launch list (below); then a cell for each window, up to 160 points
  wide, in the order the manager learned of the windows; at its right end the clock (72
  points). The window with the focus has the colour of the focus, a minimized window is dimmed. A click on
  a cell gives its window the focus (a minimized window is shown again first). The panel is hidden while the window with
  the focus has no frame and covers the screen or is of the first revision.
* **Resizing.** The corner at the bottom right of a frame, the part of its right and
  bottom edges within 24 points of the corner (the edges are 4 points wide, and the client covers the rest), is the grip. A
  press on it and a move ask the window for a bigger or smaller size: the size it had at the
  press plus the pointer's distance from the press, at least 64 by 32, at most what the
  window's buffers hold (`STAFETO_WINDOW_RESIZABLE` makes them hold the screen) and what the
  screen holds beside the window's place (the window keeps its place). The manager asks (CONFIGURE) at most once in 17 ms, the period of the
  compositor's frame clock; the points that come between are kept, and the latest is asked when
  the period is over. The window answers with the size it takes (it may take another) and posts a
  buffer of it; the service tells the manager (RESIZED) when a frame has taken that buffer, and only then does the frame
  change its size. The manager takes the size of a window from the service's list as well as from RESIZED
  (the ring drops the oldest events when it is full, and says so, so a lost RESIZED costs nothing), and a frame changes size at most once in a
  period: it is drawn again whole on a display of the new size, so a frame lags its window
  by a frame or two while the size changes, and a window that changes its size by itself at every
  frame does not make the manager draw a frame at every frame. A window whose buffers hold no more than its size has a grip
  that does nothing.
* **Maximize and restore.** The maximize button makes a window fill the work area (the screen
  below the panel, less the edges of its frame: 632 by 348 points at (4, 48)): the manager moves
  the window to the corner of the work area while it still has a size that fits there, then asks
  for the work area. The window takes the size it answers with (a client that rounds its size
  keeps it rounded). The button again asks for the size the window had and, when the
  window has taken another size than the work area's, moves it back to its place (in its place the big window
  would reach off the screen). The size the window answers with is what the manager compares with the size it had
  when the button was pressed, so a client that rounds its size (632 by 344 for 632 by 348) goes back all the same. A client that
  ignores the request (it may: the window decides) is given 250 ms; then the request is forgotten, the window stays maximized, and the
  button asks again; a window that never took the work area goes back to its place at once. A maximized window is not moved by its title or resized by its grip.
  A window whose buffers do not hold the work area is not maximized.
* **Minimize.** The minimize button hides the window and its frame (`VISIBLE 0`), and the focus goes to the window that had it before; Super and Tab skip it, and its cell in the panel is dimmed and brings it back (shown, with the focus and the top place).
* **Launch list.** The file `/etc/desk.conf` has a line for each program, `NAME PATH [ARG...]` with
  white space between the fields, and `#` begins a comment. NAME is the application id the program gives its window (the
  name the launcher shows and the manager knows the program's window by, for its SIGTERM) and PATH the file; up to 8 programs,
  8 arguments each. A click on the launcher starts the program with `posix_spawn`, as a child of
  the manager at SCHED_RR priority 30, which is the level 20 under the manager's top of 22 (the level of priority p is top - 32 + p,
  and the process service gives such a child the ceiling 21; the client of the probe reads its own kernel base level and the probe
  expects 20), with the address space limit
  below. The record of the manager is root (euid 0), which starting a child at a real-time policy needs. The manager's own
  files are close-on-exec, so a program it starts gets none of them. A file longer than 2 047 bytes is read as far as that and the
  manager says so. A line that the manager cannot take (no path, too many arguments, a name or a path too long) is
  left out and counted (`desk: bad lines in /etc/desk.conf: N`). The image of the desk (`boot-desk.img`) has the
  file of five programs of the probe's client (`xtask::desk_scenario::CONF`); a program started from a shell has no file and no
  launchers.
* **Clock.** The panel shows the time of day, UTC, as HH:MM, from the clock of POSIX. With
  `--fixed-clock` it shows 12:00 whatever the time is, which the screenshots of the probe need.
* **Moving.** A press on the bar and a move drag the window; the frame follows.
  The window stays inside the screen with its frame, and below the panel.
* **Focus.** A new window has the focus and the top place (a subscribed manager
  decides that, the service does not). A click on a frame or on a window gives
  the window the focus and the top place (the service does that). When the window
  with the focus goes, the focus goes to the window that had it last.
* **Keys.** Super and Tab give the focus to the next window in the order the
  windows were made, Super, Shift and Tab to the one before it, round the ends,
  skipping a hidden window. Super and Q ask the window with the focus to close. Super
  and Escape end the manager. The service sends the manager the Super keys and the
  keys pressed with Super held, and nothing else, so Shift must be pressed after
  Super to count.
* **Closing.** The close button (pressed and released on it; the other buttons act the same way) and Super and Q send
  the window a request (`CLOSE_REQUEST`); the program decides. A program that the
  manager started and whose window is still there after 5 s gets SIGTERM. A
  window of a program the manager did not start stays.
* **A restart.** The record `desk` of `table::desk` has `Restart::Always`. A manager that
  starts finds the windows that are open (the service lists them and tells a
  CREATE for each) and frames them as new ones, in the order of the list (the cells of the
  panel follow that order, the stack of the windows stays, and the window on top has the
  focus). The old manager's frames and panel
  go with its session and the windows of the clients stay where they were. A manager
  that restarts waits (EBUSY) until the service has seen the old session go. A
  restarted manager knows none of the programs the first one started, so it can send
  SIGTERM to no window (Super and Q on a client that ignores the request never ends it;
  the window stays until the client ends). It does not know what the first manager had maximized (a maximized
  window is a window of its size to it, and the size it had before is lost). It shows every window it adopts
  (VISIBLE 1): a window the first manager had minimized is hidden in the service for good otherwise, for the list
  says shown only for a window that is visible and has posted, so a hidden window cannot be told from one that has not posted yet. The
  programs the first manager started go on as orphans of the new manager, each with the quota of the process
  service's pool it had: the pool is sized for eight children, and the new manager's own children come on top of the orphans
  that are still alive. The process of a window is found by the
  application id the program sets, so a program that sets the id of a program the
  manager started, before that program has opened its window, takes over its entry and
  gets its SIGTERM (the harm stops at the manager's own children). INFO carrying the
  window's process, or a manager call that revokes the window on the service's side, would
  settle it properly; neither is part of M1.

## Files

* `ports/desk/policy.c`, `policy.h`: what to do for each event, with no call to the
  service. An event goes in, a queue of actions comes out (`FOCUS`, `MOVE`,
  `CLOSE`, `TERM`, `FRAME`, `UNFRAME`, `CONFIGURE`, `RESIZE_FRAME`, `VISIBLE`, `LAUNCH`,
  redraws, panel shown or hidden, `QUIT`).
  The geometry of frames and panel is here too, so the drawing and the hit tests
  agree. `policy_test.c` is its host test (`tools/test_desk_port.py` builds and
  runs it and plants faults in copies of the source to show the tests catch them).
* `ports/desk/draw.c`, `draw.h`: the LVGL objects of a frame and of the panel. Flat
  rectangles and clipped text, no radius, shadow or opacity. It knows nothing of
  windows, so a reference program on the host can draw the same pixels
  (`tools/desk-ref`, below).
* `ports/desk/launch.c`, `launch.h`: the parsing of a `--spawn` argument and of
  `/etc/desk.conf`, with no call to the system (`launch_test.c`).
* `ports/desk/desk_io.c`, `desk_io.h`: a surface is a window of the manager with an
  LVGL display over its two buffers. LVGL draws into the buffer that is free and
  posts the rectangles it redrew; the wait for the next buffer is
  `stafeto_window_wait_free`, which leaves the other bits of the channel to
  `stafeto_windows_wait`. A surface changes size with `stafeto_window_resize` and a new
  display over the same buffers, which starts in the buffer that was not posted last (the
  service holds that one until it has taken the next).
* `ports/desk/main.c`: the loop. It waits across all windows and the manager's
  ring, reads the service's list at each turn (windows made or gone, places and the
  focus come from it, so a lost event costs nothing), feeds the policy, carries out
  its actions, and draws the surfaces that changed. The moves of the pointer in
  one batch are one when a window is dragged by its title: the policy moves a window by the
  pointer's distance from where the press was, so only the last counts. The moves of a
  resize are the policy's each, for the period of the frame clock is what limits them.
* `tools/desk-ref`: the reference program of the probe, on the host (`tools/build-lvgl.py
  --host` builds it with the host's LVGL and FreeType). It draws the frames and the panel
  with `draw.c`, the patterns of the clients with `tests/desk-client/pattern.c`, lays the
  windows of the manager's trace on a black screen of 640 by 400 points in the order of the
  list, and prints the CRC-32 of the red, green and blue bytes of the screen.
* `apps/desk`: the Rust crate that links the C program (`build.rs`) with LVGL,
  FreeType and relibc, and starts the layer.

## Arguments

`desk [--trace] [--fixed-clock] [--spawn APPID,PATH[,ARG...]]...` The record of the desk
image gives `--trace`, which prints a line `desk: state ...` for each change of the service's
list (the windows from the lowest, each `name@x,y/WxH/flags`, flags `s` shown and
`f` focus; a frame is `frame(name)`) and a line `desk: panel clock=TEXT launch=A,B cells=T1:f,T2,T3:h`
for each change of the panel (the cells in the order the windows were learned of, `:f` the
focus, `:h` a minimized window), `--fixed-clock`, and three `--spawn` of `desk-client`
(`tests/desk-client`), the third of which ignores a request to close and the first of which
has buffers for the whole screen and answers a size with the size rounded down to 8. A program of
the list starts when the one before it has a window, and only when the manager
finds no client window at its start; it is what the probe needs, and `/etc/desk.conf` and the
launchers do the rest. The `--spawn` rule has two gaps that the probe does not meet: a
restart while a started program has no window yet starts it again, and a manager that
crashes in a loop before any window exists starts every program of the list at each
restart. Each program starts with an address space limit of 6 MiB (the quota of the manager is 8.6 MiB) (the manager sets
RLIMIT_AS for the spawn and puts it back; the client prints the limit it got and its scheduling, which
the probe checks). The program's quota is the manager's, 2 200 pages, since a child of
POSIX gets its parent's: the process service's pool is sized for it and eight children.

Every CONFIGURE the manager sends is a line `desk: configure NAME WxH states S period P`,
P being the time in milliseconds divided by 17: the probe checks that no window has two in a
period.

## The probe

`cargo xtask desk-probe` plays what a person does at the desk with the pointer and the keys of QEMU,
and after each step waits for the list the step must make and then compares the screen. The
probe holds a model of the desk (`xtask/src/desk_scenario.rs`): the windows from the lowest, where
each is, which are shown, which has the focus, the order of the panel's cells and the order the windows had the focus
in. From the model it writes the list the manager must print, the panel line and, with
`tools/desk-ref`, the CRC-32 the screen must have; a `screendump` of QEMU is asked for until its CRC is that one (the frames and the panel
reach the screen a few periods of the compositor after the list says so) or a minute is up.
The steps: the three clients framed; a click on a title; a drag of a title; Super and Tab and Super, Shift
and Tab; a click on a cell of the panel; a resize by the grip (a burst of eight points: the
window is asked for 240 by 145 and answers 240 by 144, and the frame must take the size the
window took); the maximize button (632 by 348 asked, 632 by 344 taken) and the same button
again; the minimize button and the panel's cell that brings the window back; the five launchers (the
last, `dock`, is 640 points wide and has no frame: sixteen windows, the panel, seven
frames, seven windows with a frame and the dock); the close button; a click on a cell and
Super and Q (the client that ignores the request gets SIGTERM after 5 s); and Super and Escape
(the record starts the manager again, which frames the windows that are open and starts no
client). The same scenario runs under `-icount` on QEMU's own emulation with the
steps of the compositor judged by the gates (a step 18 369 ticks, a band or a portion 16 328),
the sixteen windows among them. Besides the lists and the screens the run checks that each
program the manager started came up under its address space limit and at SCHED_RR priority 30,
that a window was asked for a size at most once in a period, and the pages of its own the manager held.

`cargo xtask desk` runs the manager by hand in a window of QEMU (`table-desk-manual`: the
manager with no arguments, so the real clock and no clients of the probe), with the keyboard and
the tablet; the launchers start the programs of `/etc/desk.conf`.

## Memory

The panel is 45 pages of the manager's own memory with what it holds at the start,
and each frame 262 pages for a client of 400 by 300 points (a frame of 408 by 328
points, two buffers of 131 pages), or less for a smaller client. A frame of a window whose
buffers hold more than its size (the window opened with `STAFETO_WINDOW_RESIZABLE`; the
service rounds the lines of a buffer up to a page, so a few lines over are the window's own
size too: more lines than (4096 - 1) / (4 * its width) count) has buffers for the whole screen, 500 pages, so that it can grow with its window. In the
probe the first client and the first program of the launch list are such windows: the most pages of
its own the manager held in the run was 1 279, with the panel and seven frames. Plan decision R7 had a frame of buffers for
the whole screen for every window; only the windows that can grow have one, for seven of those would take 3 500 pages of the quota. The record's quota is 2 200 pages: it holds the panel and seven frames of
400 by 300 points (1 879) with the layer, LVGL and FreeType, or the panel, one
frame of the whole screen and six of 400 by 300 (about 2 100); a frame the quota does not hold is left out and
the window stays without one (measured: `ENOMEM` for the fourth frame under a quota of 1 000 pages). A frame that cannot take the size of its window
(its buffers are too small, because the window attached its buffers after the frame was made)
is made again, at the cost of a moment without it. A frame is made at the window's size at once, with no wait: a client
that makes windows and attaches nothing must not hold the manager up. For 300 ms the manager asks again what the window's buffers hold
(each turn of its loop, no sleep), and a window that turns out to be one that can grow gets its frame again with buffers for the whole
screen (the new frame lies above the others, which a window made in that moment does not notice). A
child of the manager gets the manager's quota, so the process service's pool is
sized for it and eight children.

## Not yet

A resize by a corner other than the bottom right (the other edges need a move and a size that
agree), the requests of a client to be moved or resized (the numbers are kept in the protocol), a
window that changes its own size (its frame follows RESIZED, whoever asked), the state of a maximized or
minimized window across a restart of the manager, keys for maximizing and minimizing, and
a menu for more programs than the launchers hold.
