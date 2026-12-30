#import <Cocoa/Cocoa.h>
#include <SDL3/SDL.h>
static id scrollMonitor;
static void mirror_install_scroll(NSWindow *window);
void mirror_place(SDL_Window *window,int width,int height,int landscape,int side){
 static BOOL left; // One display window per Mirror process.
 if(side!=0) left=(side=='L');
 NSWindow *w=SDL_GetPointerProperty(SDL_GetWindowProperties(window),SDL_PROP_WINDOW_COCOA_WINDOW_POINTER,NULL);
 NSScreen *screen=w.screen ?: NSScreen.mainScreen;
 NSRect f=w.frame;
 if(!side){
  if(!scrollMonitor){
  mirror_install_scroll(w);
  w.styleMask &= ~NSWindowStyleMaskResizable;
  w.movable=NO;
  w.level=NSFloatingWindowLevel;
  w.collectionBehavior=NSWindowCollectionBehaviorStationary|NSWindowCollectionBehaviorCanJoinAllApplications|NSWindowCollectionBehaviorFullScreenNone|NSWindowCollectionBehaviorIgnoresCycle;
  }
  // Always round in portrait coordinates before transposing the video.
  CGFloat shortEdge=floor(width/w.backingScaleFactor);
  CGFloat longEdge=round(height/w.backingScaleFactor);
  NSSize video=landscape ? NSMakeSize(longEdge,shortEdge) : NSMakeSize(shortEdge,longEdge);
  f=[w frameRectForContentRect:(NSRect){NSZeroPoint,video}];
  f.origin.y=NSMaxY(screen.visibleFrame)-f.size.height;
 }
 f.origin.x=left?NSMinX(screen.visibleFrame):NSMaxX(screen.visibleFrame)-f.size.width;
 if(!NSEqualRects(w.frame,f)) [w setFrame:f display:YES animate:NO];
}

// AppKit retains the finger/momentum phases that SDL wheel events discard.
extern bool mirror_scroll(int phase,float x,float y,float dx,float dy);

void mirror_remove_scroll(void) {
    if (scrollMonitor) [NSEvent removeMonitor:scrollMonitor];
    scrollMonitor=nil;
}
static BOOL mirror_route_scroll(NSEvent *event, NSWindow *window) {
    if (event.window!=window || !event.hasPreciseScrollingDeltas) return NO;
    if (event.momentumPhase!=NSEventPhaseNone) return YES;
    NSEventPhase phase=event.phase;
    if (phase==NSEventPhaseNone) return NO; // including smooth mouse wheels
    NSView *view=window.contentView;
    NSPoint p=[view convertPoint:event.locationInWindow fromView:nil];
    CGFloat y=view.isFlipped ? p.y : NSMaxY(view.bounds)-p.y;
    int action=(phase & (NSEventPhaseEnded|NSEventPhaseCancelled)) ? 2 :
               (phase & (NSEventPhaseBegan|NSEventPhaseMayBegin)) ? 0 : 1;
    return mirror_scroll(action,p.x,y,event.scrollingDeltaX,event.scrollingDeltaY);
}
static void mirror_install_scroll(NSWindow *window) {
    mirror_remove_scroll();
    scrollMonitor=[NSEvent addLocalMonitorForEventsMatchingMask:NSEventMaskScrollWheel
        handler:^NSEvent *(NSEvent *event) {
            return mirror_route_scroll(event,window) ? nil : event;
        }];
}

// Android's input command needs display pixels, not the scaled video size.
// Resolve the effective size and run the gesture in one device-side shell.
static NSString *mirror_swipe_command(int w,int h,int x,int y,int tx,int ty) {
    return [NSString stringWithFormat:
        @"size=$(wm size | tail -n 1); size=${size##* }; "
        @"a=${size%%x*}; b=${size#*x}; "
        @"[ \"$a\" -gt 0 ] && [ \"$b\" -gt 0 ] || exit 1; "
        @"if [ %d -gt %d ]; then W=$b; H=$a; else W=$a; H=$b; fi; "
        @"exec input swipe $((%d*W/%d)) $((%d*H/%d)) $((%d*W/%d)) $((%d*H/%d)) 220",
        w,h,x,w,y,h,tx,w,ty,h];
}
void mirror_native_swipe(int w,int h,int x,int y,int tx,int ty) {
    static NSTask *task;
    if (w<1 || h<1 || task.running) return;
    NSArray *args=NSProcessInfo.processInfo.arguments;
    NSUInteger i=[args indexOfObject:@"-s"];
    if (i==NSNotFound || i+1>=args.count) return;
    [task release];
    task=[[NSTask alloc] init];
    task.executableURL=[NSURL fileURLWithPath:@"/opt/homebrew/bin/adb"];
    task.arguments=@[@"-s",args[i+1],@"shell",mirror_swipe_command(w,h,x,y,tx,ty)];
    task.standardInput=task.standardOutput=task.standardError=[NSFileHandle fileHandleWithNullDevice];
    if ([task launchAndReturnError:nil]) {
        NSTask *running=task;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC),dispatch_get_main_queue(),^{
            if (running.running) [running terminate];
        });
    }
}
