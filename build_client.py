from pathlib import Path
import re, subprocess, os, shutil
root=Path.cwd()
app=root/'build/client'
shutil.copytree('build/scrcpy-5.1/app',app,dirs_exist_ok=True)
os.chdir(app)
def edit(file, before, after):
 p=Path('src/'+file+'.c')
 s=p.read_text()
 assert before in s
 p.write_text(s.replace(before,after,1))
marker='static enum scrcpy_exit_code\nevent_loop('
edit('scrcpy',marker,(root/'panel.inc').read_text()+marker)
# Explicit user close takes precedence over a concurrent reconnect.
# SDL also synthesizes QUIT for SIGINT during transport changes.
# Only an actual window close or the scrcpy quit shortcut has user intent.
edit('scrcpy', 'static enum scrcpy_exit_code\nevent_loop(',
     'bool mirror_user_closed;\nstatic enum scrcpy_exit_code\nevent_loop(')
edit('scrcpy', 'case SDL_EVENT_QUIT:', '''case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
            case SDL_EVENT_QUIT:
                if (panel_event && event.type == SDL_EVENT_WINDOW_CLOSE_REQUESTED) mirror_user_closed = true;''')
edit('screen', 'case SDL_EVENT_QUIT:', '''case SDL_EVENT_WINDOW_CLOSE_REQUESTED:
            case SDL_EVENT_QUIT: {
                extern bool mirror_user_closed;
                if (event.type == SDL_EVENT_WINDOW_CLOSE_REQUESTED && getenv("GALAXY_PANEL_PIPE")) mirror_user_closed = true;
            }''')
edit('input_manager', 'sc_push_event(SDL_EVENT_QUIT);', '''extern bool mirror_user_closed;
                    if (getenv("GALAXY_PANEL_PIPE")) mirror_user_closed = true;
                    sc_push_event(SDL_EVENT_QUIT);''')
edit('scrcpy', '    return ret;\n}', '''    // Private exit status shared with Launcher.ended, after normal cleanup.
    return mirror_user_closed ? (enum scrcpy_exit_code) 42 : ret;
}''')
loop='while (SDL_WaitEvent(&event)) {'
edit('scrcpy',loop,'''if(has_screen && getenv("GALAXY_PANEL_PIPE")){
        // Reserve scrcpy's static user events before allocating the panel ID.
        const Uint32 count=SC_EVENT_DISCONNECTED_TIMEOUT-SDL_EVENT_USER+1;
        Uint32 base=SDL_RegisterEvents(count+1);
        panel_event=base ? base+count : 0;
        if(panel_event) {
            SDL_Thread *t=SDL_CreateThread(panel_reader,"panel",NULL);
            if(t) SDL_DetachThread(t);
        }
    }
    for (;;) {
        if (swipe.active) {
            Uint64 now = SDL_GetTicks();
            if (now >= swipe.next) swipe_tick(s, now, false);
        }
        if (drag.deadline && SDL_GetTicks() >= drag.deadline) drag_end(s);
        if (pinch.deadline && SDL_GetTicks() >= pinch.deadline) pinch_end(s);
        if (swipe.active || drag.deadline || pinch.deadline) {
            Uint64 now = SDL_GetTicks();
            Uint64 next = swipe.active ? swipe.next : drag.deadline;
            if (pinch.deadline && (!next || pinch.deadline<next)) next=pinch.deadline;
            if (!SDL_WaitEventTimeout(&event, next > now ? next-now : 0)) continue;
        } else if (!SDL_WaitEvent(&event)) break;
        if (panel_event && swipe_event(s, &event)) continue;
        if(panel_event && event.type==panel_event){
            panel_action(s,event.user.code);
            continue;
        }''')
edit('scrcpy','ret = event_loop(s, options->window);','''ret = event_loop(s, options->window);
    if (panel_event) {
        mirror_remove_scroll();
        pinch_end(s);
        drag_end(s);
    }''')
show='    sc_sdl_show_window(screen->window);\n    sc_screen_update_content_rect(screen);'
edit('screen','#define DISPLAY_MARGINS 96','''#define DISPLAY_MARGINS 96
extern void mirror_place(SDL_Window *,int,int,int,int);
static bool mirror_layout(struct sc_screen *screen, struct sc_size content) {
    if (!getenv("GALAXY_PANEL_PIPE") || !screen->req.width || !screen->req.height)
        return false;
    if (SDL_GetWindowFlags(screen->window) & (SDL_WINDOW_FULLSCREEN | SDL_WINDOW_MINIMIZED))
        return false;
    mirror_place(screen->window,screen->req.width,screen->req.height,
                 content.width > content.height,0);
    return true;
}''')
edit('screen',show,'    mirror_layout(screen, screen->content_size);\n'+show)
# Mirror owns its fixed frame even when a session suppresses scrcpy auto-resize.
edit('screen','    if (resize) {','''    if (getenv("GALAXY_PANEL_PIPE") && screen->req.width && screen->req.height) {
        screen->content_size = new_content_size;
        screen->resize_pending = !mirror_layout(screen, new_content_size);
        return;
    }
    if (resize) {''')
edit('screen','    compute_content_rect(window_size, screen->content_size,','''    // Reconcile delayed Cocoa/SDL size events before mapping pixels and input.
    if (getenv("GALAXY_PANEL_PIPE") && window_size.width && window_size.height
            && ((window_size.width > window_size.height) !=
                (screen->content_size.width > screen->content_size.height))
            && mirror_layout(screen, screen->content_size))
        window_size = sc_screen_get_window_size(screen);
    compute_content_rect(window_size, screen->content_size,''')
edit('screen','    struct sc_size target_size = new_content_size;', '''    if (mirror_layout(screen, new_content_size)) return;
    struct sc_size target_size = new_content_size;''')
edit('screen','if (screen->window_aspect_ratio_lock) {',
     'if (screen->window_aspect_ratio_lock && !getenv("GALAXY_PANEL_PIPE")) {')
edit('util/sdl','#include "sdl.h"', '#include "sdl.h"\n#include <os/log.h>')
edit('util/sdl','bool ok = SDL_RenderPresent(renderer);','''bool ok = SDL_RenderPresent(renderer);
    if (ok && getenv("GALAXY_PANEL_PIPE")) {
        static unsigned int presented;
        if (presented < 32 && ++presented == 32)
            os_log(OS_LOG_DEFAULT, "Mirror: 32 successful presents");
    }''')
edit('screen','#include "screen.h"', '#include "screen.h"\n#include <os/log.h>')
edit('screen','    sc_screen_render(screen, false);\n    return true;','''    sc_screen_render(screen, false);
    static unsigned int frames;
    if (frames < 30 && (++frames == 1 || frames == 30))
        os_log(OS_LOG_DEFAULT, "Mirror: decoded frames %{public}u",frames);
    return true;''')
edit('screen','if (screen->req.start_fps_counter) {','if (screen->req.start_fps_counter || getenv("GALAXY_PANEL_PIPE")) {')
edit('fps_counter','#include "fps_counter.h"', '#include "fps_counter.h"\n#include <os/log.h>\n#include <SDL3/SDL_timer.h>')
edit('fps_counter','    if (counter->nr_skipped) {','''    static Uint64 last_warning;
    if (counter->nr_skipped >= 5 && counter->nr_skipped * 4 >= counter->nr_rendered + counter->nr_skipped
            && (!last_warning || SDL_GetTicks() - last_warning >= 15000)) {
        last_warning = SDL_GetTicks();
        os_log(OS_LOG_DEFAULT, "Mirror: rendered %{public}u skipped %{public}u", rendered_per_second, counter->nr_skipped);
    }
    if (counter->nr_skipped) {''')
Path('config.h').write_text('''#define SCRCPY_VERSION "5.1"
#define PREFIX "/opt/homebrew/opt/scrcpy"
#define DEFAULT_LOCAL_PORT_RANGE_FIRST 27183
#define DEFAULT_LOCAL_PORT_RANGE_LAST 27199
'''+''.join('#define HAVE_'+x+' 1\n' for x in 'STRDUP ASPRINTF VASPRINTF NRAND48 JRAND48 VIDEOTOOLBOX USB'.split()))
lines=Path('meson.build').read_text().splitlines()
files=re.findall("'(src/[^']+\\.c)'",' '.join(lines[:74]+lines[96:98]+lines[125:126]+lines[131:137]))
flags=['-I/opt/homebrew/opt/libusb/include/libusb-1.0']
for x in ['ffmpeg','sdl3','libusb']:
 flags+=['-I/opt/homebrew/opt/'+x+'/include','-L/opt/homebrew/opt/'+x+'/lib']
subprocess.run(['clang','-O2','-DNDEBUG','-D_DARWIN_C_SOURCE','-I.','-Isrc',*flags,*files,str(root/'panel.m'),*'-lavformat -lavcodec -lavutil -lswresample -lSDL3 -lusb-1.0 -framework Cocoa -framework Metal -framework CoreMedia -framework CoreVideo -framework VideoToolbox -o ../scrcpy'.split()],check=True)
