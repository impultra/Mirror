#include <unistd.h>
extern void mirror_place(SDL_Window *,int,int,int,int);
static Uint32 panel_event;
static int panel_reader(void *unused) {
    unsigned char cmd;
    while (read(STDIN_FILENO,&cmd,1)==1) {
        SDL_Event ev={0};
        ev.type=panel_event;
        ev.user.code=cmd;
        if(!SDL_PushEvent(&ev)) break;
    }
    return 0;
}
static void panel_action(struct scrcpy *s,int c) {
    if (c=='L'||c=='R') {
        mirror_place(s->screen.window,0,0,0,c);
    } else if(c=='0'||c=='1') {
        struct sc_control_msg msg={.type=SC_CONTROL_MSG_TYPE_SET_DISPLAY_POWER};
        msg.set_display_power.on=c=='1';
        sc_controller_push_msg(&s->controller,&msg);
    } else if(c=='K'||c=='W') {
        struct sc_control_msg msg={.type=SC_CONTROL_MSG_TYPE_INJECT_KEYCODE};
        msg.inject_keycode.keycode=c=='K'?324:224;
        if(sc_controller_push_msg(&s->controller,&msg)){
            msg.inject_keycode.action=1;
            sc_controller_push_msg(&s->controller,&msg);
        }
    }
}
