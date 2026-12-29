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
    '''+loop+'''
        if(panel_event && event.type==panel_event){
            panel_action(s,event.user.code);
            continue;
        }''')
show='    sc_sdl_show_window(screen->window);\n    sc_screen_update_content_rect(screen);'
edit('screen',show,'''    if(getenv("GALAXY_PANEL_PIPE")){
        extern void mirror_place(SDL_Window *,int,int,int,int);
        mirror_place(screen->window,screen->req.width,screen->req.height,y,0);
    }
'''+show)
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
