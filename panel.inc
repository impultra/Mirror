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

// UHID includes the modifier state in every key report. Hold back right
// Option itself so a swipe does not also send Alt to Android.
static struct {
    bool active, altForwarded, held[SDL_SCANCODE_COUNT];
    Uint64 start, next;
    struct sc_point from, to;
    struct sc_size size;
} swipe;

static void swipe_tick(struct scrcpy *s, Uint64 now, bool cancel) {
    Uint64 elapsed = now - swipe.start;
    bool end = elapsed >= 180 || cancel;
    float t = elapsed >= 180 ? 1 : elapsed / 180.f;
    struct sc_control_msg m = {.type=SC_CONTROL_MSG_TYPE_INJECT_TOUCH_EVENT};
    m.inject_touch_event.pointer_id = 42;
    m.inject_touch_event.action = cancel ? AMOTION_EVENT_ACTION_CANCEL :
        end ? AMOTION_EVENT_ACTION_UP : elapsed ? AMOTION_EVENT_ACTION_MOVE : AMOTION_EVENT_ACTION_DOWN;
    m.inject_touch_event.pressure = end ? 0 : 1;
    m.inject_touch_event.position.screen_size = swipe.size;
    m.inject_touch_event.position.point = (struct sc_point){
        swipe.from.x + (swipe.to.x - swipe.from.x)*t,
        swipe.from.y + (swipe.to.y - swipe.from.y)*t};
    bool sent = sc_controller_push_msg(&s->controller, &m);
    swipe.active = !end && (sent || elapsed);
    swipe.next = now + 10;
}

// Pass gesture samples by value through the existing main-thread event queue.
extern void mirror_remove_scroll(void);
struct scroll_sample { float x,y,dx,dy; };
bool mirror_scroll(int phase,float x,float y,float dx,float dy) {
    if (!panel_event) return false;
    SDL_Event e={0};
    e.type=panel_event;
    e.user.code=-1-phase;
    struct scroll_sample sample={x,y,dx,dy};
    _Static_assert(sizeof(SDL_UserEvent)+sizeof sample<=sizeof e,"scroll event size");
    memcpy(e.padding+sizeof(SDL_UserEvent),&sample,sizeof sample);
    return SDL_PushEvent(&e);
}

static struct {
    bool tracking,down;
    float x,y,originX,originY;
    Uint64 deadline;
    struct sc_size size;
    struct sc_point last;
} drag;

static bool touch_send(struct scrcpy *s, uint64_t id, struct sc_size size, int action, struct sc_point point) {
    struct sc_control_msg m={.type=SC_CONTROL_MSG_TYPE_INJECT_TOUCH_EVENT};
    m.inject_touch_event.pointer_id=id;
    m.inject_touch_event.action=action;
    m.inject_touch_event.pressure=action==AMOTION_EVENT_ACTION_UP ? 0 : 1;
    m.inject_touch_event.position.screen_size=size;
    m.inject_touch_event.position.point=point;
    return sc_controller_push_msg(&s->controller,&m);
}

static bool drag_send(struct scrcpy *s,int action,struct sc_point point) {
    return touch_send(s,43,drag.size,action,point);
}

static void drag_end(struct scrcpy *s) {
    drag.tracking=false;
    // scrcpy releases the pointer slot on UP, even on focus loss/cancellation.
    if (drag.down && !drag_send(s,AMOTION_EVENT_ACTION_UP,drag.last)) {
        drag.deadline=SDL_GetTicks()+20;
        return;
    }
    drag.down=false;
    drag.deadline=0;
}

static void drag_sample(struct scrcpy *s,int phase,struct scroll_sample p) {
    if (phase==2 || phase==0) drag_end(s);
    if (phase==2 || (drag.down && !drag.tracking)) return;
    struct sc_screen *screen=&s->screen;
    SDL_FRect r=screen->rect;
    float scale=SDL_GetWindowPixelDensity(screen->window);
    if (swipe.active || SDL_GetMouseState(NULL,NULL) || scale<=0 ||
        r.w<=2 || r.h<=2 || !screen->frame_size.width || !screen->frame_size.height) {
        drag_end(s);
        return;
    }
    if (!drag.tracking) {
        if (p.x*scale<r.x || p.x*scale>=r.x+r.w ||
            p.y*scale<r.y || p.y*scale>=r.y+r.h) return;
        drag.x=drag.originX=p.x;
        drag.y=drag.originY=p.y;
        drag.size=screen->frame_size;
        drag.tracking=true;
    }
    if (drag.size.width!=screen->frame_size.width || drag.size.height!=screen->frame_size.height) {
        drag_end(s);
        return;
    }
    drag.deadline=SDL_GetTicks()+300;
    drag.x=SDL_clamp(drag.x+p.dx,(r.x+1)/scale,(r.x+r.w-1)/scale);
    drag.y=SDL_clamp(drag.y+p.dy,(r.y+1)/scale,(r.y+r.h-1)/scale);
    if (!drag.down) {
        // Resting two fingers on the pad must never produce a tap.
        if (SDL_fabsf(drag.x-drag.originX)+SDL_fabsf(drag.y-drag.originY)<2) return;
        drag.last=sc_screen_convert_window_to_frame_coords(screen,drag.originX,drag.originY);
        if (!drag_send(s,AMOTION_EVENT_ACTION_DOWN,drag.last)) return;
        drag.down=true;
    }
    struct sc_point point=sc_screen_convert_window_to_frame_coords(screen,drag.x,drag.y);
    if ((point.x!=drag.last.x || point.y!=drag.last.y) &&
        drag_send(s,AMOTION_EVENT_ACTION_MOVE,point)) drag.last=point;
}

// SDL's Cocoa backend converts magnifyWithEvent into incremental pinch scales.
// Use the existing scrcpy touch channel, with a fixed center for each gesture.
static struct {
    bool tracking, vertical;
    int down;
    float x,y,radius,limit,density;
    struct sc_size size;
    struct sc_point last[2];
    Uint64 deadline;
} pinch;

static bool pinch_send(struct scrcpy *s, int i, int action, float radius) {
    struct sc_point point=pinch.last[i];
    if (action!=AMOTION_EVENT_ACTION_UP) {
        float d=i ? radius : -radius;
        point=sc_screen_convert_window_to_frame_coords(&s->screen,
            (pinch.x+(pinch.vertical?0:d))/pinch.density,
            (pinch.y+(pinch.vertical?d:0))/pinch.density);
    }
    if (!touch_send(s,44+i,pinch.size,action,point)) return false;
    pinch.last[i]=point;
    return true;
}

static void pinch_end(struct scrcpy *s) {
    pinch.tracking=false;
    while (pinch.down) {
        if (!pinch_send(s,pinch.down-1,AMOTION_EVENT_ACTION_UP,0)) {
            pinch.deadline=SDL_GetTicks()+20;
            return;
        }
        --pinch.down;
    }
    pinch.deadline=0;
}

static void pinch_event(struct scrcpy *s,const SDL_PinchFingerEvent *p) {
    struct sc_screen *screen=&s->screen;
    if (p->type==SDL_EVENT_PINCH_END) {pinch_end(s);return;}
    if (p->type==SDL_EVENT_PINCH_BEGIN) {
        pinch_end(s);
        if (pinch.down || swipe.active || screen->paused || !screen->window ||
            SDL_GetMouseFocus()!=screen->window ||
            (p->windowID && SDL_GetWindowID(screen->window)!=p->windowID)) return;
        float x,y;
        if (SDL_GetMouseState(&x,&y)) return;
        SDL_FRect r=screen->rect;
        float scale=SDL_GetWindowPixelDensity(screen->window);
        x*=scale;y*=scale;
        if (scale<=0 || r.w<40 || r.h<40 || x<r.x || y<r.y ||
            x>=r.x+r.w || y>=r.y+r.h || !screen->frame_size.width || !screen->frame_size.height) return;
        drag_end(s);
        if (drag.down) return;
        float span=SDL_min(r.w,r.h);
        float roomX=SDL_min(x-r.x,r.x+r.w-x),roomY=SDL_min(y-r.y,r.y+r.h-y);
        pinch.vertical=roomX<span*.30f && roomY>roomX;
        float limit=SDL_clamp(SDL_max(roomX,roomY),span*.20f,span*.48f);
        if (!pinch.vertical && roomX>=span*.30f) limit=SDL_min(limit,roomX);
        float padX=pinch.vertical?1:limit, padY=pinch.vertical?limit:1;
        pinch.x=SDL_clamp(x,r.x+padX,r.x+r.w-padX);
        pinch.y=SDL_clamp(y,r.y+padY,r.y+r.h-padY);
        pinch.limit=limit-1;
        pinch.radius=SDL_min(span*.15f,pinch.limit*.5f);
        pinch.density=scale;
        pinch.size=screen->frame_size;
        pinch.tracking=true;
        pinch.deadline=SDL_GetTicks()+1200;
        return;
    }
    if (!pinch.tracking) return;
    if (screen->paused || pinch.size.width!=screen->frame_size.width ||
        pinch.size.height!=screen->frame_size.height || !(p->scale>0)) {
        pinch_end(s);return;
    }
    pinch.deadline=SDL_GetTicks()+1200;
    float next=SDL_clamp(pinch.radius*p->scale,2.f,pinch.limit);
    if (next==pinch.radius) return;
    while (pinch.down<2) {
        if (!pinch_send(s,pinch.down,AMOTION_EVENT_ACTION_DOWN,pinch.radius)) {
            pinch_end(s);return;
        }
        ++pinch.down;
    }
    for (int i=0;i<2;i++) {
        if (!pinch_send(s,i,AMOTION_EVENT_ACTION_MOVE,next)) {pinch_end(s);return;}
    }
    pinch.radius=next;
}

extern void mirror_native_swipe(int w,int h,int x,int y,int tx,int ty);
static bool swipe_event(struct scrcpy *s, SDL_Event *ev) {
    if (ev->type==SDL_EVENT_PINCH_BEGIN || ev->type==SDL_EVENT_PINCH_UPDATE ||
        ev->type==SDL_EVENT_PINCH_END) {
        pinch_event(s,&ev->pinch);
        return true;
    }
    if (ev->type==panel_event && ev->user.code<0) {
        if (pinch.tracking || pinch.down) return true;
        struct scroll_sample p;
        memcpy(&p,ev->padding+sizeof(SDL_UserEvent),sizeof p);
        drag_sample(s,-1-ev->user.code,p);
        return true;
    }
    if (ev->type==SDL_EVENT_WINDOW_FOCUS_LOST || ev->type==SDL_EVENT_MOUSE_BUTTON_DOWN ||
        ev->type==SDL_EVENT_WINDOW_HIDDEN) {pinch_end(s);drag_end(s);}
    if (ev->type==SDL_EVENT_WINDOW_PIXEL_SIZE_CHANGED) pinch_end(s);
    if (ev->type == SDL_EVENT_WINDOW_FOCUS_LOST) {
        if (swipe.active) swipe_tick(s, SDL_GetTicks(), true);
        memset(swipe.held, 0, sizeof swipe.held);
    }
    if (ev->type != SDL_EVENT_KEY_DOWN && ev->type != SDL_EVENT_KEY_UP) return false;
    SDL_Scancode key = ev->key.scancode;
    if (key == SDL_SCANCODE_RALT) {
        if (ev->type == SDL_EVENT_KEY_DOWN) return true;
        bool forwarded = swipe.altForwarded;
        swipe.altForwarded = false;
        return !forwarded;
    }
    SDL_Keymod mods = ev->key.mod;
    bool right = (mods & SDL_KMOD_RALT) != 0;
    bool arrow = key == SDL_SCANCODE_UP || key == SDL_SCANCODE_DOWN ||
                 key == SDL_SCANCODE_LEFT || key == SDL_SCANCODE_RIGHT;
    if (arrow && swipe.held[key]) {
        if (ev->type == SDL_EVENT_KEY_UP) swipe.held[key] = false;
        return true;
    }
    if (!arrow || !right || ev->type == SDL_EVENT_KEY_UP || ev->key.repeat ||
        (mods & (SDL_KMOD_CTRL|SDL_KMOD_LALT|SDL_KMOD_GUI|SDL_KMOD_SHIFT))) {
        if (right) swipe.altForwarded = true;
        return false;
    }
    float dx=0, dy=0;
    switch (key) {
        case SDL_SCANCODE_UP: dy=.20f; break;
        case SDL_SCANCODE_DOWN: dy=-.20f; break;
        case SDL_SCANCODE_LEFT: dx=.35f; break;
        case SDL_SCANCODE_RIGHT: dx=-.35f; break;
        default: return false;
    }
    swipe.held[key] = true;
    struct sc_screen *screen = &s->screen;
    SDL_FRect r = screen->rect;
    float mx, my;
    if (pinch.tracking || pinch.down || drag.tracking || drag.down || swipe.active || r.w<=1 || r.h<=1 || SDL_GetMouseState(&mx,&my)) return true;
    float scale = SDL_GetWindowPixelDensity(screen->window);
    if (scale<=0) return true;
    // SDL reports window points, but the video rect uses drawable pixels.
    float x = mx*scale-r.x, y = my*scale-r.y;
    if (SDL_GetMouseFocus()!=screen->window || x<0 || y<0 || x>=r.w || y>=r.h) {
        x = r.w*.5f;
        y = r.h*.5f;
    }
    // Keep the entire horizontal swipe inside the video, clear of edge gestures.
    if (dx != 0) {
        const float margin = .05f*r.w;
        const float travel = dx*r.w;
        x = SDL_clamp(x, margin - SDL_min(travel, 0.f),
                      r.w - margin - SDL_max(travel, 0.f));
    }
    float tx = SDL_clamp(x+dx*r.w, 0.f, r.w-1);
    float ty = SDL_clamp(y+dy*r.h, 0.f, r.h-1);
    // Avoid turning a blocked outward swipe into a tap.
    if (SDL_fabsf(tx-x)+SDL_fabsf(ty-y)<10*scale) return true;
    swipe.from = sc_screen_convert_window_to_frame_coords(screen,
        (r.x+x)/scale, (r.y+y)/scale);
    swipe.to = sc_screen_convert_window_to_frame_coords(screen,
        (r.x+tx)/scale, (r.y+ty)/scale);
    if (dy != 0) {
        mirror_native_swipe(screen->frame_size.width,screen->frame_size.height,
                            swipe.from.x,swipe.from.y,swipe.to.x,swipe.to.y);
        return true;
    }
    swipe.size = screen->frame_size;
    swipe.start = SDL_GetTicks();
    swipe_tick(s, swipe.start, false);
    return true;
}
