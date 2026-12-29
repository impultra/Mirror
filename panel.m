#import <Cocoa/Cocoa.h>
#include <SDL3/SDL.h>
void mirror_place(SDL_Window *window,int width,int height,int top,int side){
 NSWindow *w=SDL_GetPointerProperty(SDL_GetWindowProperties(window),SDL_PROP_WINDOW_COCOA_WINDOW_POINTER,NULL);
 NSScreen *screen=w.screen ?: NSScreen.mainScreen;
 NSRect f=w.frame;
 if(!side){
  w.styleMask &= ~NSWindowStyleMaskResizable;
  w.movable=NO;
  w.level=NSFloatingWindowLevel;
  w.collectionBehavior=NSWindowCollectionBehaviorStationary|NSWindowCollectionBehaviorCanJoinAllApplications|NSWindowCollectionBehaviorIgnoresCycle;
  f=[w frameRectForContentRect:NSMakeRect(0,0,floor(width/w.backingScaleFactor),round(height/w.backingScaleFactor))];
  f.origin.y=NSMaxY(screen.visibleFrame)-f.size.height;
 }
 f.origin.x=side=='L'?NSMinX(screen.visibleFrame):NSMaxX(screen.visibleFrame)-f.size.width;
 [w setFrame:f display:YES animate:NO];
}
