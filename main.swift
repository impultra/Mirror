import os.log
import Cocoa
import Security
import CryptoKit
import LocalAuthentication

enum MirrorVault {
 static let key=[kSecClass:kSecClassGenericPassword,kSecAttrService:"local.impultra.GalaxyMirror.Touch.v1",kSecAttrAccount:"Paired phone"] as [CFString:Any]
 static func get() throws -> Data? {
 var q=key;q[kSecReturnData]=true
 var obj:CFTypeRef?
 let s=SecItemCopyMatching(q as CFDictionary,&obj)
 if s==errSecItemNotFound{return nil}
 guard s==0,let d=obj as? Data else{throw Failure.key}
 return d
 }
 static func save(_ data:Data)->Bool {
 var q=key;q[kSecValueData]=data
 return SecItemAdd(q as CFDictionary,nil)==errSecSuccess
 }
 static func forget()->Bool {let s=SecItemDelete(key as CFDictionary);return s==0 || s==errSecItemNotFound}
 static func derive(_ shared:SharedSecret,_ device:String)->SymmetricKey {
 shared.hkdfDerivedSymmetricKey(using:SHA256.self,salt:Data("Mirror.Touch.v1".utf8),sharedInfo:Data(device.utf8),outputByteCount:32)
 }
 static func seal(_ pin:Data,_ device:String)throws->Data {
 guard SecureEnclave.isAvailable,let acl=SecAccessControlCreateWithFlags(nil,kSecAttrAccessibleWhenUnlockedThisDeviceOnly,[.biometryCurrentSet,.privateKeyUsage],nil) else{throw Failure.key}
 let sk=try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl:acl)
 let peer=P256.KeyAgreement.PrivateKey()
 let box=try AES.GCM.seal(pin,using:derive(peer.sharedSecretFromKeyAgreement(with:sk.publicKey),device))
 return try JSONEncoder().encode([sk.dataRepresentation,peer.publicKey.x963Representation,box.combined!])
 }
 static func open(_ data:Data,_ device:String)throws->Data {
 let parts=try JSONDecoder().decode([Data].self,from:data)
 guard parts.count==3 else{throw Failure.key}
 let ctx=LAContext();ctx.localizedFallbackTitle="";ctx.localizedReason="使用已保存的 PIN 解锁配对的 S24 Ultra"
 defer{ctx.invalidate()}
 let k=try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation:parts[0],authenticationContext:ctx)
 let shared=try k.sharedSecretFromKeyAgreement(with:P256.KeyAgreement.PublicKey(x963Representation:parts[1]))
 return try AES.GCM.open(AES.GCM.SealedBox(combined:parts[2]),using:derive(shared,device))
 }
 enum Failure:Error {case key}
}
final class PinField:NSSecureTextField {
 override func performKeyEquivalent(with event:NSEvent)->Bool {
 if event.modifierFlags.contains(.command),["c","x","v"].contains(event.charactersIgnoringModifiers ?? ""){return true}
 return super.performKeyEquivalent(with:event)
 }
}
enum PhoneLock {
 static let adb="/opt/homebrew/bin/adb"
 static let status="dumpsys window policy | grep -E '^ +(showing|inputRestricted|occluded)='"
 static func shell(_ d:String,_ cmd:String,limit:Double=6)->String {
 let proc=Process(),out=Pipe()
 proc.executableURL=URL(fileURLWithPath:adb);proc.arguments=["-s",d,"shell",cmd]
 proc.standardOutput=out;proc.standardError=FileHandle.nullDevice
 do{try proc.run()}catch{return ""}
 let timeout=DispatchWorkItem{if proc.isRunning{proc.terminate()}}
 DispatchQueue.global().asyncAfter(deadline:.now()+limit,execute:timeout)
 let bytes=out.fileHandleForReading.readDataToEndOfFile()
 proc.waitUntilExit();timeout.cancel()
 guard proc.terminationStatus==0 else{return ""}
 return String(decoding:bytes,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines)
 }
 static func state(_ s:String)->Bool? {
 let lines=s.split(separator:"\n").map{$0.trimmingCharacters(in:.whitespaces)}
 if lines.contains("showing=true") && lines.contains("inputRestricted=true"){return true}
 if lines.contains("showing=false") && lines.contains("inputRestricted=false"){return false}
 return nil
 }
 static func validPIN(_ data:Data)->Bool {
 (4...6).contains(data.count) && data.allSatisfy{(48...57).contains($0)}
 }
 static func confirmed(_ dev:String,_ expected:String,locked:Bool)->Bool {
 let result=shell(dev,"""
 getprop ro.serialno
 for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
   w=$(\(status))
   if echo "$w" | grep -q '^ *showing=\(locked)$' && echo "$w" | grep -q '^ *inputRestricted=\(locked)$'; then echo confirmed; exit 0; fi
   sleep .10
 done
 exit 1
 """)
 return !expected.isEmpty && result==expected+"\nconfirmed"
 }
 static func reveal(_ dev:String,_ expected:String) {
 guard expected.range(of:"^[a-zA-Z0-9]+$",options:.regularExpression) != nil else{return}
 _=shell(dev,"""
 [ "$(getprop ro.serialno)" = '\(expected)' ] || exit 1
 w=$(\(status))
 echo "$w" | grep -q '^ *showing=true$' || exit 1
 echo "$w" | grep -q '^ *inputRestricted=true$' || exit 1
 echo "$w" | grep -q '^ *occluded=false$' || exit 1
 dumpsys power | grep -q 'mWakefulness=Awake' || exit 1
 focus=$(dumpsys window | grep mCurrentFocus)
 echo "$focus" | grep -q ' u0 Bouncer}' && exit 0
 echo "$focus" | grep -q ' u0 NotificationShade}' || exit 1
 input -d 0 swipe 720 2480 720 600 210
 """,limit:2)
 }
 // One transport round trip. Only inspect focus and readiness flags, never field contents.
 static let prepare="""
 getprop ro.serialno
 read t0 rest < /proc/uptime || t0=-
 swiped=0
 attached=0
 for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16; do
   if [ "$attached" = 1 ] || [ "$(dumpsys input | grep -cE '^ +Device [0-9]+: Mirror Numeric Keyboard$')" = 1 ]; then
     if [ "$attached" = 0 ]; then read t1 rest < /proc/uptime || t1=-; fi
     attached=1
     w=$(\(status))
     echo "$w" | grep -q '^ *showing=true$' || exit 1
     echo "$w" | grep -q '^ *inputRestricted=true$' || exit 1
     if echo "$w" | grep -q '^ *occluded=false$' && dumpsys power | grep -q 'mWakefulness=Awake'; then
       focus=$(dumpsys window | grep mCurrentFocus)
       if echo "$focus" | grep -q ' u0 Bouncer}'; then
         ui=$(dumpsys activity service com.android.systemui/.SystemUIService | grep -E 'mPrimaryBouncerFullyShown=|mIsBouncerShowing:')
         if echo "$ui" | grep -q 'mPrimaryBouncerFullyShown=true' && echo "$ui" | grep -q 'mIsBouncerShowing: true'; then
           \(status)
           dumpsys window | grep mCurrentFocus | grep ' u0 Bouncer}'
           result=$?
           read t2 rest < /proc/uptime || t2=-
           echo "mirror_clock $t0 $t1 $t2"
           exit "$result"
         fi
       elif [ "$swiped" = 0 ] && echo "$focus" | grep -q ' u0 NotificationShade}'; then
         input -d 0 swipe 720 2480 720 600 210
         swiped=1
         continue
       fi
     fi
   fi
   sleep .06
 done
 exit 1
 """
 static let focusCheck="""
 getprop ro.serialno
 [ "$(dumpsys input | grep -cE '^ +Device [0-9]+: Mirror Numeric Keyboard$')" = 1 ] || exit 1
 dumpsys power | grep -q 'mWakefulness=Awake' || exit 1
 ui=$(dumpsys activity service com.android.systemui/.SystemUIService | grep -E 'mPrimaryBouncerFullyShown=|mIsBouncerShowing:')
 echo "$ui" | grep -q 'mPrimaryBouncerFullyShown=true' || exit 1
 echo "$ui" | grep -q 'mIsBouncerShowing: true' || exit 1
 \(status)
 dumpsys window | grep mCurrentFocus | grep ' u0 Bouncer}'
 """
 static func ready(_ s:String,_ expected:String)->Bool {
 !expected.isEmpty && s.hasPrefix(expected+"\n") && state(s)==true && s.contains("occluded=false") && s.contains(" u0 Bouncer}")
 }
 struct Timing {
 let origin:Double
 var marks=[Int]()
 var attach = -1, page = -1, registration = -1, preparation = -1
 mutating func mark(){
 marks.append(Int(((ProcessInfo.processInfo.systemUptime-origin)*1000).rounded()))
 }
 mutating func split(_ response:String){
 guard let line=response.split(separator:"\n").last,line.hasPrefix("mirror_clock ") else{return}
 let t=line.split(separator:" ").dropFirst().compactMap{Double($0)}
 guard t.count==3,t.allSatisfy({$0.isFinite && $0>=0}),t[0]<=t[1],t[1]<=t[2],t[2]-t[0]<60 else{return}
 attach=Int(((t[1]-t[0])*1000).rounded())
 page=Int(((t[2]-t[1])*1000).rounded())
 }
 var stages:[Int] {zip(marks,[0]+marks).map{$0-$1}}
 func report(_ ok:Bool){
 let m=stages+Array(repeating:-1,count:6)
 os_log("Mirror: unlock_ms ok=%{public}d total=%{public}d remainingWait=%{public}d registerWrite=%{public}d prepare=%{public}d recheck=%{public}d keyWrite=%{public}d confirm=%{public}d insidePrepare_attach=%{public}d insidePrepare_page=%{public}d",ok ? 1:0,ok ? (marks.last ?? -1) : Int((ProcessInfo.processInfo.systemUptime-origin)*1000),m[0],registration,preparation,m[1],m[2],m[3],attach,page)
 }
 }
 // Created only on a manual unlock. No secret is passed to the preparation task.
 final class Preparation {
 let p=Process(),pipe=Pipe()
 private(set) var registrationMS = -1, prepareMS = -1, response=""
 func start(_ dev:String,_ expected:String,after reveal:DispatchGroup) {
 guard expected.range(of:"^[a-zA-Z0-9]+$",options:.regularExpression) != nil else{return}
 let begin=ProcessInfo.processInfo.systemUptime
 let check="[ \"$(getprop ro.serialno)\" = '\(expected)' ] || exit 1\n"
 p.executableURL=URL(fileURLWithPath:adb)
 p.arguments=["-s",dev,"shell","-T",check+"exec hid -"]
 p.standardInput=pipe;p.standardOutput=FileHandle.nullDevice;p.standardError=FileHandle.nullDevice
 do {
 try p.run()
 DispatchQueue.global().asyncAfter(deadline:.now()+25){[weak p] in
 if let p=p,p.isRunning {p.terminate()}
 }
 let registration=#"{"id":1,"command":"register","name":"Mirror Numeric Keyboard","vid":4617,"pid":9274,"bus":"usb","descriptor":[5,1,9,6,161,1,5,7,25,224,41,231,21,0,37,1,117,1,149,8,129,2,149,1,117,8,129,1,149,6,117,8,21,0,37,101,5,7,25,0,41,101,129,0,192]}"#
 try pipe.fileHandleForWriting.write(contentsOf:Data((registration+"\n").utf8))
 let sent=ProcessInfo.processInfo.systemUptime
 registrationMS=Int(((sent-begin)*1000).rounded())
 reveal.wait()
 let checking=ProcessInfo.processInfo.systemUptime
 response=shell(dev,check+prepare)
 prepareMS=Int(((ProcessInfo.processInfo.systemUptime-checking)*1000).rounded())
 } catch {return}
 }
 func close(){
 try? pipe.fileHandleForWriting.close()
 if p.isRunning{DispatchQueue.global().asyncAfter(deadline:.now()+2){[p] in if p.isRunning{p.terminate()}}}
 }
 }
 static func keyboard(_ dev:String, _ expected:String,_ pin:Data,session:Preparation,timing:inout Timing,phase:inout String,valid:()->Bool)->Bool {
 let p=session.p,output=session.pipe.fileHandleForWriting
 timing.registration=session.registrationMS
 timing.preparation=session.prepareMS
 timing.split(session.response)
 guard validPIN(pin),valid(),!expected.isEmpty else{return false}
 phase="未确认临时键盘或 PIN 页面就绪，未输入 PIN。"
 guard p.isRunning else{return false}
 // If the screen went back to sleep during authentication, re-establish the
 // page once after wake. Never repeat key submission.
 if !ready(session.response,expected) {
 guard session.response.isEmpty,valid(),p.isRunning else{return false}
 guard expected.range(of:"^[a-zA-Z0-9]+$",options:.regularExpression) != nil else{return false}
 let retry=shell(dev,"[ \"$(getprop ro.serialno)\" = '\(expected)' ] || exit 1\n"+prepare)
 timing.split(retry)
 guard ready(retry,expected),valid(),p.isRunning else{return false}
 }
 // Always obtain a fresh, post-authentication observation, even for a fast Touch ID.
 phase="未能及时复核 PIN 页焦点，未输入 PIN。"
 let start=ProcessInfo.processInfo.systemUptime
 let fresh=shell(dev,focusCheck,limit:2.5)
 timing.mark()
 guard ready(fresh,expected),valid(),p.isRunning,ProcessInfo.processInfo.systemUptime-start<2.5 else{return false}
 do{
 var events=Data()
 defer{events.resetBytes(in:0..<events.count)}
 for b in pin {
 let scan=b==48 ? 39 : Int(b)-19
 for v in [scan,0] {
 events.append(contentsOf:"{\"id\":1,\"command\":\"report\",\"report\":[0,0,\(v),0,0,0,0,0]}\n".utf8)
 events.append(contentsOf:"{\"id\":1,\"command\":\"delay\",\"duration\":20}\n".utf8)
 }
 }
 guard p.isRunning,valid() else{return false}
 phase="已提交一次按键，但未确认解锁。请查看手机，勿连续重试。"; try output.write(contentsOf:events)
 timing.mark()
 var ok=confirmed(dev,expected,locked:false) && valid()
 // Only recheck identity and lock state. Never replay input.
 if !ok && valid() {
 Thread.sleep(forTimeInterval:0.35)
 if valid() {
 let snapshot=shell(dev,"getprop ro.serialno; "+status,limit:1.5)
 ok=snapshot.hasPrefix(expected+"\n") && state(snapshot)==false && valid()
 }
 }
 timing.mark()
 return ok
 }catch{}
 return false
 }
}

import Cocoa
let root = Bundle.main.bundlePath + "/Contents/Resources/"
func run(_ path:String,_ args:[String]) -> String {
 let p=Process(), out=Pipe()
 p.executableURL=URL(fileURLWithPath:path);p.arguments=args;p.standardOutput=out;p.standardError=FileHandle.nullDevice
 do {try p.run()} catch{return ""}
 let d=out.fileHandleForReading.readDataToEndOfFile();p.waitUntilExit()
 return p.terminationStatus == 0 ? String(decoding:d,as:UTF8.self).trimmingCharacters(in:.whitespacesAndNewlines) : ""
}
final class EndpointFields:NSView,NSTextFieldDelegate {
 let prefs:UserDefaults
 let key="MirrorManualParts"
 var boxes=[NSTextField]()
 init(_ defaults:UserDefaults = .standard){
 prefs=defaults
 super.init(frame:NSRect(x:0,y:0,width:320,height:62))
 let saved=prefs.stringArray(forKey:key) ?? []
 for i in 0...4 {
 let x=CGFloat(i*60)
 let b=NSTextField(frame:NSRect(x:x,y:3,width:i==4 ? 80:48,height:29))
 b.font = .monospacedDigitSystemFont(ofSize:16,weight:.medium)
 b.alignment = .center;b.tag=i;b.delegate=self;b.cell?.usesSingleLineMode=true
 b.placeholderString=i==4 ? "端口":"–"
 b.setAccessibilityLabel(i==4 ? "端口":"IP 地址第\(i+1)段")
 if saved.count==5 {b.stringValue=saved[i]}
 addSubview(b);boxes.append(b)
 if i>0 {boxes[i-1].nextKeyView=b}
 if i<4 {label(i==3 ? ":":".",x+48,8,12)}
 }
 label("IP 地址",0,37,120);label("端口",240,37,80)
 }
 required init?(coder:NSCoder){fatalError()}
 func label(_ text:String,_ x:CGFloat,_ y:CGFloat,_ w:CGFloat){
 let l=NSTextField(labelWithString:text);l.frame=NSRect(x:x,y:y,width:w,height:19)
 l.textColor = .secondaryLabelColor;l.alignment=w==12 ? .center:.left;addSubview(l)
 }
 var parts:[String]{boxes.map{$0.stringValue}}
 var endpoint:String? {
 if parts.allSatisfy({$0.isEmpty}) {return ""}
 let nums=parts.compactMap{Int($0)}
 guard nums.count==5,nums.prefix(4).allSatisfy({(0...255).contains($0)}),(1025...65535).contains(nums[4]) else{return nil}
 return nums.prefix(4).map{String($0)}.joined(separator:".")+":"+String(nums[4])
 }
 func controlTextDidChange(_ note:Notification){
 guard let b=note.object as? NSTextField else{return}
 let s=b.stringValue.trimmingCharacters(in:.whitespacesAndNewlines).replacingOccurrences(of:"：",with:":")
 let split=s.split(whereSeparator:{$0=="." || $0==":"}).map(String.init)
 if (4...5).contains(split.count),split.enumerated().allSatisfy({i,v in v.count <= (i==4 ? 5:3) && v.utf8.allSatisfy{(48...57).contains($0)}}){
 for i in split.indices {boxes[i].stringValue=split[i]}
 boxes[4].selectText(nil)
 } else {
 let digits=s.utf8.filter{(48...57).contains($0)}
 let clean=String(decoding:digits.prefix(b.tag==4 ? 5:3),as:UTF8.self)
 if clean != b.stringValue {b.stringValue=clean}
 if b.tag<4 && (clean.count==3 || (!clean.isEmpty && (s.hasSuffix(".") || s.hasSuffix(":")))) {boxes[b.tag+1].selectText(nil)}
 }
 prefs.set(parts,forKey:key)
 }
}

let app=NSApplication.shared
class KeyButton:NSButton {
 var hover=false
 override func updateTrackingAreas(){
 super.updateTrackingAreas()
 trackingAreas.forEach{removeTrackingArea($0)}
 addTrackingArea(NSTrackingArea(rect:.zero,options:[.mouseEnteredAndExited,.activeAlways,.inVisibleRect],owner:self,userInfo:nil))
 }
 override func mouseEntered(with event:NSEvent){hover=true;needsDisplay=true}
 override func mouseExited(with event:NSEvent){hover=false;needsDisplay=true}
 override func draw(_ dirtyRect:NSRect){
 let x=bounds.midX,y=bounds.midY
 if hover || isHighlighted {
 NSColor.labelColor.withAlphaComponent(isHighlighted ? 0.15 : 0.07).setFill()
 NSBezierPath(roundedRect:NSRect(x:x-19,y:y-15,width:38,height:30),xRadius:12,yRadius:12).fill()
 }
 let p=NSBezierPath()
 p.lineWidth=1.8;p.lineCapStyle = .round;p.lineJoinStyle = .round
 if tag==1002 {
 NSColor.labelColor.withAlphaComponent(0.82).setFill()
 for dx:CGFloat in [-6,0,6]{NSBezierPath(ovalIn:NSRect(x:x+dx-1.7,y:y-1.7,width:3.4,height:3.4)).fill()}
 return
 }
 if tag==120 {
 for dx:CGFloat in [-1,1] {
 for dy:CGFloat in [-1,1] {
 p.move(to:NSPoint(x:x+dx*4,y:y+dy*7.5))
 p.line(to:NSPoint(x:x+dx*7,y:y+dy*7.5))
 p.curve(to:NSPoint(x:x+dx*9,y:y+dy*5.5),controlPoint1:NSPoint(x:x+dx*8.2,y:y+dy*7.5),controlPoint2:NSPoint(x:x+dx*9,y:y+dy*6.7))
 p.line(to:NSPoint(x:x+dx*9,y:y+dy*3))
 }
 }
 p.appendOval(in:NSRect(x:x-3.2,y:y-3.2,width:6.4,height:6.4))
 }
 else if tag==187 {for dx:CGFloat in [-6,0,6]{p.move(to:NSPoint(x:x+dx,y:y-6.5));p.line(to:NSPoint(x:x+dx,y:y+6.5))}}
 else if tag==3 {p.appendRoundedRect(NSRect(x:x-7,y:y-7,width:14,height:14),xRadius:4.5,yRadius:4.5)}
 else {p.move(to:NSPoint(x:x+3.5,y:y+7));p.line(to:NSPoint(x:x-3.5,y:y));p.line(to:NSPoint(x:x+3.5,y:y-7))}
 NSColor.labelColor.withAlphaComponent(0.82).setStroke();p.stroke()
 }
}
class Panel:NSPanel {
 override var canBecomeKey:Bool {true}
 private var anchor:NSRect?
 func dock(_ rect:NSRect){
   anchor=rect
   super.setFrame(rect,display:true,animate:false)
 }
 override func constrainFrameRect(_ rect:NSRect,to screen:NSScreen?)->NSRect {anchor ?? rect}
 override func setFrame(_ rect:NSRect,display flag:Bool){super.setFrame(anchor ?? rect,display:flag)}
 override func setFrame(_ rect:NSRect,display flag:Bool,animate:Bool){
   super.setFrame(anchor ?? rect,display:flag,animate:anchor == nil && animate)
 }
 override func setFrameOrigin(_ pt:NSPoint){super.setFrameOrigin(anchor?.origin ?? pt)}
 override func setFrameTopLeftPoint(_ pt:NSPoint){
   if let a=anchor {super.setFrameOrigin(a.origin)} else {super.setFrameTopLeftPoint(pt)}
 }
}
// Only called from the existing status poll, on the main thread.
struct LinkHealth {
 var slow=0, failures=0, attempts=[Double]()
 var nextCheck=0.0
 mutating func reset(){slow=0;failures=0}
 mutating func reserve(_ now:Double)->Bool {
 attempts.removeAll{now-$0>=600}
 guard attempts.count<2,now-(attempts.last ?? -1000)>=90 else{return false}
 attempts.append(now);reset();return true
 }
 mutating func suspect(_ seconds:Double,failed:Bool,now:Double)->Bool {
 slow = seconds>=0.8 ? slow+1 : 0
 failures = failed ? failures+1 : 0
 guard (slow>=4 || failures>=2),now>=nextCheck else{return false}
 reset();nextCheck=now+60;return true
 }
 static func tcp(_ dev:String)->(Int,Int) {
 guard dev.contains(":") else{return (-1,-1)}
 let out=run("/usr/bin/nettop",["-m","tcp","-p","adb","-n","-L","1","-J","interface,rtt_avg,re-tx"])
 for row in out.split(separator:"\n") {
 let fields=row.split(separator:",",omittingEmptySubsequences:false)
 if fields.count>=4 && fields[0].hasSuffix("<->"+dev) {
 let ms=Double(fields[3].split(separator:" ").first ?? "") ?? -1
 return (Int(ms),Int(fields[2]) ?? -1)
 }
 }
 return (-1,-1)
 }
}
// Read the live Space order only at launch, activation and Space changes.
// macOS has no public API for the ordinal of the active desktop.
enum MirrorDesktop {
 static func first(_ display:[String:Any])->Bool? {
 guard let spaces=display["Spaces"] as? [[String:Any]],
       let desktop=spaces.first(where:{ ($0["type"] as? Int)==0 }),
       let first=desktop["ManagedSpaceID"] as? NSNumber,
       let current=display["Current Space"] as? [String:Any],
       let active=current["ManagedSpaceID"] as? NSNumber else{return nil}
 return first==active
 }
 static func active()->Bool {
 typealias Connection = @convention(c) ()->Int32
 typealias Displays = @convention(c) (Int32)->Unmanaged<CFArray>?
 if let handle=dlopen(nil,RTLD_NOW) {
 defer {dlclose(handle)}
 if let c=dlsym(handle,"CGSMainConnectionID"),let f=dlsym(handle,"CGSCopyManagedDisplaySpaces"),
    let list=unsafeBitCast(f,to:Displays.self)(unsafeBitCast(c,to:Connection.self)())?.takeRetainedValue() as? [[String:Any]],
    let display=list.first,let result=first(display){return result}
 }
 // Fall back to the system's saved Space layout on other macOS releases.
 if let config=UserDefaults.standard.persistentDomain(forName:"com.apple.spaces")?["SpacesDisplayConfiguration"] as? [String:Any],
 let data=config["Management Data"] as? [String:Any],let monitors=data["Monitors"] as? [[String:Any]],let display=monitors.first,let result=first(display){return result}
 return true
 }
}
class Launcher:NSObject,NSApplicationDelegate {
 var health=LinkHealth()
 var videoStartedAt=0.0
 var startupRetryAt = -Double.infinity
 var recovering=false
 func confirmLink(_ epoch:Int,_ stamp:Int,_ dev:String,_ latency:Double){
 let target=usbID
 DispatchQueue.global(qos:.utility).async {
 let metrics=LinkHealth.tcp(dev)
 let start=ProcessInfo.processInfo.systemUptime
 let id=PhoneLock.shell(dev,"getprop ro.serialno",limit:2.5)
 let probe=ProcessInfo.processInfo.systemUptime-start
 DispatchQueue.main.async {
 guard epoch==self.routingEpoch,dev==self.device,let p=self.mirror,p.isRunning,!self.switching,!self.quitting else{return}
 let current=stamp==self.lockRevision && !self.busy && self.bar?.isOnActiveSpace==true
 let bad=id.isEmpty || (id==target && probe>=0.65)
 let retry=current && bad && self.health.reserve(ProcessInfo.processInfo.systemUptime)
 os_log("Mirror: status_ms=%{public}d probe_ms=%{public}d tcp_ms=%{public}d retransmitted_bytes_total=%{public}d reconnect=%{public}d",Int(latency*1000),Int(probe*1000),metrics.0,metrics.1,retry ? 1 : 0)
 if retry {
 self.recovering=true;self.switching=true
 p.interrupt()
 DispatchQueue.main.asyncAfter(deadline:.now()+3){
 if self.mirror === p && p.isRunning && self.recovering {p.terminate()}
 }
 } else {self.checkAudio(epoch)}
 }
 }
 }

 // Inspect connected outputs, not the active stream (REMOTE_SUBMIX during forwarding).
 static let mediaProbe = #"dumpsys audio | sed -En '/^ *Connected devices: *$/,/^ *$/ { /^ *Connected devices:/p; /DeviceInfo: type:0x(80|100|200|20000000) /s/.*/BT_MEDIA/p; }'"#
 var bluetoothMedia=false
 static func wantsMacAudio(_ state:String, _ bluetooth:Bool)->Bool {
 state=="off" && !bluetooth
 }
 var audio:Process?
 var routingEpoch=0
 var retryAudioAt=Date.distantPast
 var missingState=0
 func stopAudio(){
 if let a=audio,a.isRunning{a.interrupt()}
 }
 func endRouting(){
 routingEpoch += 1
 stopAudio()
 }
 func checkAudio(_ epoch:Int){
 guard epoch==routingEpoch,mirror?.isRunning==true else{return}
 if mirrorWindowID==nil || busy {
 DispatchQueue.main.asyncAfter(deadline:.now()+0.3){self.checkAudio(epoch)}
 return
 }
 let dev=device,stamp=lockRevision
 DispatchQueue.global(qos:.utility).async {
 let begin=ProcessInfo.processInfo.systemUptime
 let snapshot=PhoneLock.shell(dev,"dumpsys SurfaceFlinger --displays | grep -E 'connectionType=|powerMode='; "+PhoneLock.status+"; "+Launcher.mediaProbe+"; getprop ro.serialno")
 let latency=ProcessInfo.processInfo.systemUptime-begin
 let state=self.parsePanel(snapshot)
 let keyguard=snapshot.hasSuffix("\n"+self.usbID) ? PhoneLock.state(snapshot) : nil
 DispatchQueue.main.async {
 guard epoch==self.routingEpoch,self.mirror?.isRunning==true else{return}
 guard stamp==self.lockRevision && !self.busy else{self.checkAudio(epoch);return}
 if dev != self.usbID && !self.switching && !self.quitting && self.bar.isOnActiveSpace {
 if self.health.suspect(latency,failed:snapshot.isEmpty,now:ProcessInfo.processInfo.systemUptime) {
 self.confirmLink(epoch,stamp,dev,latency);return
 }
 } else {self.health.reset()}
 if snapshot.contains("Connected devices:") {
 self.bluetoothMedia=snapshot.contains("BT_MEDIA")
 }
 self.panelKnown = !state.isEmpty
 if self.panelKnown {self.lastDark=state=="off"}
 self.refreshLock(keyguard)
 if !self.busy {self.checkCable()}
 self.missingState=state.isEmpty ? self.missingState+1 : 0
 if self.bluetoothMedia || state=="on" || self.missingState>=3 {
 self.stopAudio()
 self.retryAudioAt = .distantPast
 } else if Launcher.wantsMacAudio(state,self.bluetoothMedia),self.audio?.isRunning != true,Date()>=self.retryAudioAt {
 let a=Process()
 a.executableURL=URL(fileURLWithPath:Bundle.main.bundlePath+"/Contents/Helpers/Mirror.app/Contents/MacOS/GalaxyAudio")
 var env=ProcessInfo.processInfo.environment
 env["PATH"]="/opt/homebrew/bin:/usr/bin:/bin";env["ADB"]="/opt/homebrew/bin/adb";env["SDL_MAC_BACKGROUND_APP"]="1"
 a.environment=env
 a.arguments=["-s",dev,"--no-video","--no-window","--no-control","--no-power-on","--audio-source=output","--require-audio","--no-terminal-title"]
 a.standardInput=FileHandle.nullDevice;a.standardOutput=FileHandle.nullDevice;a.standardError=FileHandle.nullDevice
 self.retryAudioAt=Date().addingTimeInterval(5)
 do {try a.run();self.audio=a} catch {self.audio=nil}
 }
 DispatchQueue.main.asyncAfter(deadline:.now()+1){self.checkAudio(epoch)}
 }
 }
 }

 var locked:Bool?
 var busy=false
 var restoreAfterUnlock=true
 let panelKey=NSButton()
 var titleTop:CGFloat=0
 var cap:Panel!
 let shot=KeyButton()
 let more=KeyButton()
 var lockRevision=0,lastDark=false
 var panelPipe=Pipe()
 var panelPending=false
 var panelKnown=false
 func panelState(_ dev:String)->String {
 let result=run("/opt/homebrew/bin/adb",["-s",dev,"shell","dumpsys SurfaceFlinger --displays | grep -E 'connectionType=|powerMode='"])
 return parsePanel(result)
 }
 func parsePanel(_ result:String)->String {
 var internalPanel=false
 for line in result.components(separatedBy:"\n") {
 if line.contains("connectionType="){internalPanel=line.contains("connectionType=Internal")}
 if internalPanel && line.contains("powerMode="){
 if line.contains("powerMode=OFF"){return "off"}
 if line.contains("powerMode=ON"){return "on"}
 return ""
 }
 }
 return ""
 }
 // A modal run loop inside a main-queue callback blocks ended() on disconnect.
 var lockNotice:NSAlert?
 @objc func dismissLockNotice(){
 lockNotice?.window.orderOut(nil)
 lockNotice=nil
 }
 func showLockNotice(_ message:String){
 dismissLockNotice()
 let alert=NSAlert()
 alert.messageText="Mirror";alert.informativeText=message
 let button=alert.addButton(withTitle:"好")
 button.target=self;button.action=#selector(dismissLockNotice)
 lockNotice=alert
 alert.window.level = .floating
 alert.window.center()
 alert.window.makeKeyAndOrderFront(nil)
 }
 func report(_ title:String,_ message:String){
 let a=NSAlert();a.messageText=title;a.informativeText=message
 app.activate(ignoringOtherApps:true);a.runModal()
 }
 func actionMenu()->NSMenu {
 let m=NSMenu();m.autoenablesItems=false
 func item(_ title:String,_ symbol:String,_ tag:Int,_ key:String="",_ mods:NSEvent.ModifierFlags = .option){
 let i=NSMenuItem(title:title,action:#selector(choose(_:)),keyEquivalent:key)
 i.target=self;i.tag=tag;i.keyEquivalentModifierMask=mods
 i.image=NSImage(systemSymbolName:symbol,accessibilityDescription:nil)
 m.addItem(i)
 }
 let route=NSMenuItem(title:bluetoothMedia ? "蓝牙音频已连接 · 手机直接播放" : "亮屏时手机出声 · 熄屏时 Mac 出声",action:nil,keyEquivalent:"");route.isEnabled=false;m.addItem(route)
 let lockItem=NSMenuItem(title:locked == true ? "使用 Touch ID 解锁手机" : locked == false ? "锁定手机" : "正在检查锁屏状态",action:#selector(lockTap(_:)),keyEquivalent:"")
 lockItem.target=self
 lockItem.tag=locked == true ? 1 : 0
 lockItem.image=NSImage(systemSymbolName:locked == true ? "lock.open" : "lock",accessibilityDescription:nil)
 lockItem.isEnabled = locked != nil && !busy && !panelPending && !switching
 m.addItem(lockItem)
 m.addItem(.separator())
 let position=lastFrame ?? bar.frame
 if position.midX < (bar.screen ?? NSScreen.main)!.visibleFrame.midX {
 item("向右贴靠","rectangle.righthalf.filled",302)
 } else {
 item("向左贴靠","rectangle.lefthalf.filled",301)
 }
 m.addItem(.separator())
 item("最近任务","rectangle.stack",187,"s")
 item("返回桌面","house",3,"h")
 item("返回上一级","chevron.left",4,"b")
 m.addItem(.separator())
 let remove=NSMenuItem(title:"移除已保存的手机 PIN…",action:#selector(forgetPIN),keyEquivalent:"")
 remove.target=self;remove.isEnabled = !busy;m.addItem(remove)
 item("快捷键一览","keyboard",203)
 m.addItem(.separator())
 item("退出 Mirror","power",204,"q",.command)
 return m
 }
 @objc func showActions(_ sender:NSButton){
 guard bar.isVisible else{return}
 let menu=actionMenu()
 let point=NSPoint(x:self.cap.frame.maxX-menu.size.width,y:self.cap.frame.minY)
 menu.popUp(positioning:nil,at:point,in:nil)
 self.more.hover=false;self.more.needsDisplay=true
 }
 func refreshPanelKey(){
 let hint=panelKnown ? (lastDark ? "点亮手机屏幕（⌥ ⇧ O）" : "熄灭手机屏幕（⌥ O）") : "正在检查屏幕状态"
 let symbol=panelKnown ? (lastDark ? "sun.max" : "moon") : "circle.dotted"
 panelKey.image=NSImage(systemSymbolName:symbol,accessibilityDescription:nil)?.withSymbolConfiguration(.init(pointSize:17,weight:.medium))
 panelKey.toolTip=hint;panelKey.setAccessibilityLabel(hint)
 panelKey.isEnabled=panelKnown && !busy && !panelPending && !switching
 }
 @objc func togglePanel(_ sender:NSButton){
 guard panelKey.isEnabled,mirror?.isRunning==true,!switching,!busy,!panelPending else{return}
 setPanel(lastDark)
 }
 func setPanel(_ on:Bool){
 guard mirror?.isRunning==true else{return}
 let dev=device,epoch=routingEpoch
 do {try panelPipe.fileHandleForWriting.write(contentsOf:Data([on ? 49 : 48]))}
 catch {report("屏幕切换失败","请重新连接手机。");return}
 panelPending=true;refreshPanelKey()
 DispatchQueue.global().asyncAfter(deadline:.now()+0.65){
 let s=self.panelState(dev)
 DispatchQueue.main.async{
 guard epoch==self.routingEpoch else{return}
 self.panelPending=false
 self.panelKnown = !s.isEmpty
 if self.panelKnown {self.lastDark=s=="off"}
 self.refreshPanelKey()
 if s != (on ? "on":"off") {self.report("未确认屏幕状态","请检查手机是否已锁屏，或点投屏画面后使用左 Option 加 O 熄屏、左 Option 加 Shift 加 O 亮屏。")}
 }
 }
 }
 @objc func choose(_ item:NSMenuItem){
 switch item.tag{
 case 301,302:
 guard mirror?.isRunning==true else {report("贴靠失败","请重新打开投屏。");return}
 let left=item.tag==301
 do {
 try panelPipe.fileHandleForWriting.write(contentsOf:Data([left ? 76 : 82]))
 pendingEdge=left
 lastCandidate=nil
 follow()
 } catch {report("贴靠失败","请重新打开投屏。")}
 case 3,4,187:if let b=buttons.first(where:{$0.tag==item.tag}){tap(b)}
 case 204:DispatchQueue.main.async {app.terminate(nil)}
 case 203:report("快捷键一览","""
先点一下投屏画面，再使用快捷键。

触控板与鼠标
双指滑动　滚动或翻页
双指捏合／张开　围绕指针缩放
Control + 按住拖动　绕画面中心缩放或旋转
右 Option + 方向键　在指针所在位置滑动

以下使用左 Option（⌥）
⌥ O ／ ⌥ ⇧ O　熄屏／亮屏
⌥ H ／ ⌥ B ／ ⌥ S　主页／返回／最近任务
⌥ N ／ ⌥ ⇧ N　展开／收起通知栏
⌥ Z ／ ⌥ ⇧ Z　暂停／恢复投屏画面

文件与输入
拖入普通文件　传到手机「下载」文件夹
拖入 APK　尝试安装应用
中文输入　用 Mac 英文键盘打拼音，在手机微信输入法选字。复制的图片和文字可从关联设备提示中选择。
""")
 default:break
 }
 }
 var bar:Panel!
 var buttons=[NSButton]()
 var pid:Int32=0
 var device=""
 var mirror:Process?
 let queue=DispatchQueue(label:"navigation")
 func applicationDidFinishLaunching(_ n:Notification){
 app.applicationIconImage=NSImage(contentsOfFile:root+"Galaxy.icns")
 let menu=NSMenu(), sub=NSMenu()
 let mainItem=NSMenuItem();menu.addItem(mainItem);mainItem.submenu=sub
 sub.addItem(withTitle:"退出 Mirror",action:#selector(NSApplication.terminate(_:)),keyEquivalent:"q")
 let edits=NSMenuItem();menu.addItem(edits);let edit=NSMenu(title:"编辑");edits.submenu=edit
 for (t,a,k) in [("剪切","cut:","x"),("拷贝","copy:","c"),("粘贴","paste:","v"),("全选","selectAll:","a")]{edit.addItem(withTitle:t,action:Selector(a),keyEquivalent:k)}
 app.mainMenu=menu
 NSWorkspace.shared.notificationCenter.addObserver(self,selector:#selector(didChangeSpace(_:)),name:NSWorkspace.activeSpaceDidChangeNotification,object:nil)
 connectOnDesktop()
 }
 var waitingForDesktop=false
 var desktopActive=true
 func connectOnDesktop(){
 guard !quitting else{return}
 desktopActive=MirrorDesktop.active()
 guard desktopActive else{waitingForDesktop=true;return}
 waitingForDesktop=false
 queue.async {
 let dev=run("/bin/zsh",[root+"connect"])
 DispatchQueue.main.async { self.start(dev,nil,recoveryDark:CommandLine.arguments.contains("--resume-asleep") ? false : nil) }
 }
 }
 func fail(_ reason:String,canEnter:Bool=true){
 app.activate(ignoringOtherApps:true)
 let a=NSAlert();a.messageText="Mirror";a.informativeText=reason
 let address=EndpointFields()
 if canEnter {
 a.accessoryView=address
 a.informativeText += "\n\n按 Tab 切换，满三位自动跳转。填写无线调试主页的端口，请勿输入配对码。"
 }
 a.addButton(withTitle:"重新连接")
 if canEnter {a.addButton(withTitle:"自动查找")}
 a.addButton(withTitle:"退出")
 if canEnter {a.window.initialFirstResponder=address.boxes[address.parts.prefix(4).allSatisfy{!$0.isEmpty} ? 4:0]}
 let response=a.runModal()
 if response == .alertFirstButtonReturn || (canEnter && response == .alertSecondButtonReturn) {
 let manual=canEnter && response == .alertFirstButtonReturn
 guard let value=manual ? address.endpoint : "" else {DispatchQueue.main.async{self.start("!invalid",nil)};return}
 let progress=NSPanel(contentRect:NSRect(x:0,y:0,width:320,height:84),styleMask:[.titled],backing:.buffered,defer:false)
 progress.title="Mirror";progress.isReleasedWhenClosed=false
 let spin=NSProgressIndicator(frame:NSRect(x:28,y:30,width:24,height:24))
 spin.style = .spinning;spin.startAnimation(nil)
 let msg=NSTextField(labelWithString:value.isEmpty ? "正在查找手机…":"正在连接手机…")
 msg.frame=NSRect(x:70,y:31,width:230,height:22)
 progress.contentView?.addSubview(spin);progress.contentView?.addSubview(msg)
 progress.center();progress.makeKeyAndOrderFront(nil)
 queue.async {
 let dev:String
 if value.isEmpty { dev=run("/bin/zsh",[root+"connect"]) }
 else {
 let p=Process(),input=Pipe(),out=Pipe()
 p.executableURL=URL(fileURLWithPath:"/usr/bin/python3")
 p.arguments=["-I",root+"discover.py","--manual"]
 p.standardInput=input;p.standardOutput=out;p.standardError=FileHandle.nullDevice
 do {
 try p.run()
 try input.fileHandleForWriting.write(contentsOf:Data((value+"\n").utf8))
 try input.fileHandleForWriting.close()
 dev=String(decoding:out.fileHandleForReading.readDataToEndOfFile(),as:UTF8.self)
 p.waitUntilExit()
 }catch{dev="!invalid"}
 }
 DispatchQueue.main.async{progress.orderOut(nil);self.start(dev,nil)}
 }
 } else {app.terminate(nil)}
 }
 let usbID=(try? String(contentsOfFile:root+"target",encoding:.utf8))?.trimmingCharacters(in:.whitespacesAndNewlines) ?? ""
 var switching=false
 var quitting=false
 var usbBlocked=false
 var nextCheck=Date.distantPast
 func checkCable(){
 guard !quitting,!switching,device != usbID,mirror?.isRunning==true,Date()>=nextCheck else{return}
 nextCheck=Date().addingTimeInterval(2)
 let epoch=routingEpoch
 queue.async {
 let rows=run("/opt/homebrew/bin/adb",["devices"])
 let present=rows.components(separatedBy:"\n").contains(self.usbID+"\tdevice")
 let good=present && run("/usr/bin/python3",["-I",root+"discover.py","--usb-only"])==self.usbID
 DispatchQueue.main.async{
 guard epoch==self.routingEpoch,!self.quitting,!self.switching,!self.busy else{return}
 if !present && rows.hasPrefix("List of devices"){self.usbBlocked=false}
 if good && !self.usbBlocked,let p=self.mirror,p.isRunning {
 self.switching=true
 p.interrupt()
 }
 }
 }
 }
 func ended(_ proc:Process){
 guard mirror === proc,!quitting else{return}
 // The window can close while scrcpy is showing its disconnect overlay.
 // Do not let automatic USB promotion or Wi-Fi recovery reopen it.
 if proc.terminationReason == .exit && proc.terminationStatus == 42 {
 os_log("Mirror: explicit window close")
 app.terminate(nil)
 return
 }
 os_log("Mirror: video exit status=%{public}d wired=%{public}d switching=%{public}d",proc.terminationStatus,device==usbID ? 1:0,switching ? 1:0)
 endRouting()
 let promote=switching
 let wired=device==usbID
 let lost = !wired && !promote && proc.terminationReason == .exit && proc.terminationStatus==2
 let repair = recovering || (lost && health.reserve(ProcessInfo.processInfo.systemUptime))
 let previous=device
 let dark=lastDark
 recovering=false
 switching=false
 // A generic SDL quit just after launch is not evidence of a red-button click.
 let now=ProcessInfo.processInfo.systemUptime
 let earlyExit = !promote && proc.terminationReason == .exit && proc.terminationStatus==0 && now-videoStartedAt<10
 if !promote && !earlyExit && (proc.terminationStatus==0 || proc.terminationReason == .uncaughtSignal && [SIGTERM,SIGINT].contains(proc.terminationStatus)) {app.terminate(nil);return}
 bar?.orderOut(nil);cap?.orderOut(nil)
 pid=0
 if earlyExit {
 guard now-startupRetryAt>60 else {fail("投屏窗口启动后再次退出，已暂停自动重试。");return}
 startupRetryAt=now
 os_log("Mirror: retry after early SDL quit")
 }
 if lost && !repair {fail("无线连接反复断开，已暂停自动重连。");return}
 if wired || promote || repair || earlyExit {
 usbBlocked=wired && proc.terminationStatus==1
 queue.async {
 let recoveryArgs=repair ? ["--recover",previous] : []
 // A USB re-enumeration can complete while scrcpy displays its disconnect overlay.
 let args = wired && proc.terminationStatus==1 ? ["--wifi"] : recoveryArgs
 let next=run("/usr/bin/python3",["-I",root+"discover.py"]+args)
 DispatchQueue.main.async{if !self.quitting{self.start(next,nil,recoveryDark:repair ? dark : nil)}}
 }
 } else if proc.terminationStatus==1 {fail("投屏启动失败，请检查手机连接。")}
 else {app.terminate(nil)}
 }
 func start(_ dev:String,_ old:Int32?,recoveryDark:Bool?=nil){
 guard !quitting else{return}
 desktopActive=MirrorDesktop.active()
 guard desktopActive else{waitingForDesktop=true;return}
 health.reset()
 if dev.isEmpty || dev.hasPrefix("!") {
 let errors = [
 "!invalid":"请填写完整的局域网地址，每段为 0–255，端口为 1025–65535。",
 "!target":"启动器缺少手机识别信息。请先恢复启动器配置，无需重置手机配对。",
 "!missing":"Mac 暂时没收到这台手机的无线调试广播。请检查两端是否在同一局域网。若刚唤醒电脑，请稍后点「重新连接」。",
 "!auth":"无线调试授权未通过。请在手机的无线调试页面检查这台 Mac 的配对记录。",
 "!refused":"连接被拒绝。请核对无线调试主页的当前端口，端口可能已变化。",
 "!timeout":"连接超时，目标端口没有及时响应。",
 "!noroute":"Mac 无法到达该地址。请核对手机当前的局域网地址。",
 "!denied":"系统拒绝建立本地连接。请检查 Mac 的本地网络访问权限。",
 "!route":"无法连接该地址，尚未核实手机身份。",
 "!unverified":"端口可达，但未能核实设备身份。",
 "!adb":"Mac 上找不到 ADB。请检查 Android Platform Tools。"]
 fail(errors[dev] ?? "Mac 无法完成连接检查，请重新连接。",canEnter:dev != "!adb" && dev != "!target");return
 }
 device=dev
 let screen=NSScreen.main!.visibleFrame
 let monitor=NSScreen.main!
 let did=monitor.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as! CGDirectDisplayID
 let mm=CGDisplayScreenSize(did).width
 let density=monitor.backingScaleFactor
 let points=172.5 * monitor.frame.width / (mm>0 ? mm : 290.53) / hypot(1440.0,3120.0)
 let width=Int((1440*points*density).rounded()), h=Int((3120*points*density).rounded())
 let x=Int(max(screen.minX,screen.maxX-1440*points).rounded()), top=Int(monitor.frame.maxY-screen.maxY)+30
 if let pid=old {
 NSRunningApplication(processIdentifier:pid)?.activate(options:[])
 Timer.scheduledTimer(withTimeInterval:1,repeats:true){_ in if kill(pid,0) != 0 {app.terminate(nil)}}
 } else {
 let p=Process();mirror=p
 p.executableURL=URL(fileURLWithPath:Bundle.main.bundlePath+"/Contents/Helpers/Mirror.app/Contents/MacOS/scrcpy")
 var env=ProcessInfo.processInfo.environment;env["PATH"]="/opt/homebrew/bin:/usr/bin:/bin";env["ADB"]="/opt/homebrew/bin/adb";env["SDL_MAC_BACKGROUND_APP"]="1";env["GALAXY_PANEL_PIPE"]="1";p.environment=env;panelPipe=Pipe();p.standardInput=panelPipe
 p.arguments=["-s",dev,"-m","1600","-b","4M","--max-fps=120","--keyboard=uhid","--no-clipboard-autosync","--no-audio","--turn-screen-off","--video-codec=h264","--video-codec-options=vendor.qti-ext-enc-low-latency.enable:int=1","--window-title=Samsung S24 Ultra · \(dev==usbID ? "USB" : "Wi-Fi")","--window-width=\(width)","--window-height=\(h)","--window-x=\(x)","--window-y=\(top)"]
 if let dark=recoveryDark {
 var args=p.arguments ?? []
 if !dark {args.removeAll{$0=="--turn-screen-off"}}
 args.append("--no-power-on");p.arguments=args
 }
 p.standardOutput=FileHandle.nullDevice;p.standardError=FileHandle.nullDevice
 p.terminationHandler={proc in DispatchQueue.main.async {self.ended(proc)}}
 videoStartedAt=ProcessInfo.processInfo.systemUptime
 do{try p.run()}catch{fail("无法启动 scrcpy。");return}
 }
 if bar != nil {
 pid=mirror!.processIdentifier
 mirrorWindowID=nil;lastCandidate=nil;lastFrame=nil;missingSince=nil;pendingEdge=nil
 expectedVideo=CGSize(width:CGFloat(width)/density,height:CGFloat(h)/density)
 retryAudioAt = .distantPast;missingState=0
 panelPending=false;panelKnown=false;refreshPanelKey();routingEpoch+=1;checkAudio(routingEpoch)
 return
 }
 let y=old == nil ? NSScreen.main!.frame.maxY-CGFloat(h)-138 : screen.minY+12
 bar=Panel(contentRect:NSRect(x:screen.maxX-288,y:max(y,screen.minY+5),width:288,height:40),styleMask:[.borderless],backing:.buffered,defer:false)
 bar.titleVisibility = .hidden;bar.titlebarAppearsTransparent=true;bar.isMovableByWindowBackground=false;bar.hidesOnDeactivate=false;bar.level = .floating;bar.isReleasedWhenClosed=false
 expectedVideo=CGSize(width:CGFloat(width)/density,height:CGFloat(h)/density)
 mirrorWindowID=nil;lastCandidate=nil;lastFrame=nil
 bar.animationBehavior = .none
 bar.collectionBehavior = [.stationary,.canJoinAllApplications,.fullScreenNone,.ignoresCycle]
 bar.isOpaque=false;bar.backgroundColor = .clear;bar.hasShadow=true
 let bg=NSVisualEffectView(frame:bar.contentView!.bounds)
 bg.material = .popover;bg.state = .active;bg.blendingMode = .behindWindow
 bg.wantsLayer=true;bg.layer?.cornerRadius=16;bg.layer?.cornerCurve = .continuous;bg.layer?.masksToBounds=true
 bg.layer?.borderWidth=0.7;bg.layer?.borderColor=NSColor.white.withAlphaComponent(0.20).cgColor
 bar.contentView=bg
 for (i,t) in [("最近任务","line.3.horizontal",187),("主页","square",3),("返回","chevron.left",4)].enumerated(){
 let b=KeyButton();b.target=self;b.action=#selector(tap(_:));b.setAccessibilityLabel(t.0)
 b.frame=NSRect(x:16+i*86,y:4,width:84,height:40);b.isBordered=false;b.tag=t.2;b.toolTip=t.0+"（点投屏画面后按左 ⌥ "+["S","H","B"][i]+"）"
 if let img=NSImage(systemSymbolName:t.1,accessibilityDescription:t.0){ b.image=img.withSymbolConfiguration(.init(pointSize:18,weight:.medium));b.imagePosition = .imageOnly }
 if i==0 {b.image=nil;b.imagePosition = .noImage;b.title="Ⅲ";b.font=NSFont.systemFont(ofSize:21)}
 bar.contentView!.addSubview(b);buttons.append(b)
 }
 pid=old ?? mirror!.processIdentifier
 panelPending=false;panelKnown=false;refreshPanelKey();routingEpoch += 1;checkAudio(routingEpoch)
 DispatchQueue.main.asyncAfter(deadline:.now()+1.2){ guard self.desktopActive,MirrorDesktop.active(),self.bar.isVisible,self.bar.isOnActiveSpace else{return}; NSRunningApplication(processIdentifier:self.pid)?.activate(options:[.activateAllWindows]) }
 shot.tag=120 // Android KEYCODE_SYSRQ triggers the system screenshot.
 shot.isBordered=false;shot.target=self;shot.action=#selector(tap(_:))
 shot.toolTip="手机截图（保存到手机相册）";shot.setAccessibilityLabel("手机截图")
 bar.contentView!.addSubview(shot)
 more.tag=1002;more.isBordered=false;more.target=self;more.action=#selector(showActions(_:))
 more.toolTip="锁屏与解锁、左右贴靠与快捷键";more.setAccessibilityLabel("更多操作与快捷键")
 panelKey.isBordered=false;panelKey.target=self;panelKey.action=#selector(togglePanel(_:));panelKey.imagePosition = .imageOnly
 bar.contentView!.addSubview(panelKey);refreshLock(nil)
 cap=Panel(contentRect:NSRect(x:0,y:0,width:38,height:30),styleMask:[.borderless,.nonactivatingPanel],backing:.buffered,defer:false)
 cap.level=NSWindow.Level(rawValue: NSWindow.Level.floating.rawValue + 1);cap.collectionBehavior=bar.collectionBehavior;cap.hidesOnDeactivate=false;cap.hasShadow=false;cap.isOpaque=false;cap.backgroundColor = .clear;cap.animationBehavior = .none;cap.isReleasedWhenClosed=false
 more.frame=cap.contentView!.bounds;more.autoresizingMask=[.width,.height];cap.contentView!.addSubview(more)
 follow()
 Timer.scheduledTimer(withTimeInterval:0.075,repeats:true){[weak self] _ in self?.follow()}
 }
 @objc func didChangeSpace(_ note:Notification){
 desktopActive=MirrorDesktop.active()
 if waitingForDesktop {
 DispatchQueue.main.asyncAfter(deadline:.now()+0.5){ [weak self] in
 guard let self=self,self.waitingForDesktop else{return}
 self.connectOnDesktop()
 }
 }
 // Spaces manages visibility. Do not move or re-order the panel during a transition.
 lastCandidate=nil; pendingEdge=nil
 resumeAt=ProcessInfo.processInfo.systemUptime+0.45
 missingSince=nil
 }
 var pendingEdge:Bool?
 var screensAtDock:[NSRect]=[]
 var expectedVideo=CGSize.zero
 var mirrorWindowID:Int?
 var lastCandidate:NSRect?
 var lastFrame:NSRect?
 var resumeAt:TimeInterval=0
 var missingSince:TimeInterval?
 var mirrorWasActive=false
 func mirrorRect(_ list:[[String:Any]],top:CGFloat)->NSRect? {
 for row in list {
 guard (row["kCGWindowOwnerPID"] as? Int32)==pid,
       (row["kCGWindowLayer"] as? Int)==NSWindow.Level.floating.rawValue,
       let id=row["kCGWindowNumber"] as? Int,mirrorWindowID==nil || mirrorWindowID==id,
       let b=row["kCGWindowBounds"] as? [String:CGFloat],
       let x=b["X"],let y=b["Y"],let h=b["Height"],let w=b["Width"] else {continue}
 let size=w>h ? CGSize(width:expectedVideo.height,height:expectedVideo.width) : expectedVideo
 guard abs(w-size.width)<=3, h-size.height >= -2,h-size.height<=52 else{continue}
 titleTop=top-y
 mirrorWindowID=id
 return NSRect(x:x,y:top-y-h-40,width:w,height:40)
 }
 return nil
 }
 func follow(){
 let now=ProcessInfo.processInfo.systemUptime
 guard desktopActive,now>=resumeAt else{return}
 if lastFrame != nil && !bar.isOnActiveSpace && bar.isVisible {missingSince=nil;return}
 guard let list=CGWindowListCopyWindowInfo([.optionOnScreenOnly,.excludeDesktopElements],0) as? [[String:Any]],
 let frame=mirrorRect(list,top:NSScreen.screens.first?.frame.maxY ?? 0),
 NSScreen.screens.contains(where:{$0.frame.intersection(frame).width >= min(frame.width,120)}) else {
 lastCandidate=nil
 if missingSince==nil {missingSince=now}
 if bar.isVisible && bar.isOnActiveSpace && now-(missingSince ?? now)>0.75 {bar.orderOut(nil);cap?.orderOut(nil);mirrorWasActive=false}
 return
 }
 missingSince=nil
 let screens=NSScreen.screens.map{$0.frame}
 var edgeMatched=false
 if let left=pendingEdge, let screen=NSScreen.screens.first(where:{$0.frame.contains(NSPoint(x:frame.midX,y:frame.midY))}) {
 let area=screen.visibleFrame
 edgeMatched=abs(frame.minX-(left ? area.minX : max(area.minX,area.maxX-frame.width)))<1
 }
 if let previous=lastFrame, frame != previous, frame.width==previous.width,
    screens==screensAtDock, !edgeMatched, bar.isVisible {
   // WindowServer can report transitional positions even before a Space change notification.
   lastCandidate=nil
   if bar.frame != previous {bar.dock(previous)}
   return
 }
 let jump=lastFrame.map{abs($0.minX-frame.minX)>100 || abs($0.minY-frame.minY)>100 || $0.width != frame.width} ?? true
 if !edgeMatched && (!bar.isVisible || jump) && lastCandidate != frame {lastCandidate=frame;return}
 lastCandidate=frame
 if edgeMatched {pendingEdge=nil}
 screensAtDock=screens
 lastFrame=frame
 let w=frame.width
 if bar.frame != frame {
 bar.dock(frame) 
 }
 let controls=[shot]+buttons+[panelKey]
 let count=CGFloat(controls.count)
 let slot=min(108,w/count)
 let offset=(w-count*slot)/2
 for (i,b) in controls.enumerated(){let rect=NSRect(x:offset+CGFloat(i)*slot,y:1,width:slot,height:38);if b.frame != rect {b.frame=rect}}
 let active=NSWorkspace.shared.frontmostApplication?.processIdentifier == pid
 if !bar.isVisible || (active && !mirrorWasActive) {
 bar.contentView?.layoutSubtreeIfNeeded()
 bar.orderFrontRegardless()
 }
 layoutMenu(frame)
 mirrorWasActive=active
 }
 @objc func tap(_ b:NSButton){
 let args=["-s",device,"shell","input","keyevent",String(b.tag)]
 queue.async { _=run("/opt/homebrew/bin/adb",args)}
 }
 func applicationShouldHandleReopen(_ sender:NSApplication,hasVisibleWindows flag:Bool)->Bool{if let modal=app.modalWindow {modal.makeKeyAndOrderFront(nil);return false}
 if pid>0,MirrorDesktop.active(),let target=NSRunningApplication(processIdentifier:pid) {
 target.unhide()
 target.activate(options:[.activateAllWindows])
 mirrorWasActive=false
 }
 return false}
 func applicationWillTerminate(_ n:Notification){
 quitting=true
 switching=false
 routingEpoch+=1
 bar?.orderOut(nil);cap?.orderOut(nil)
 let children=[mirror,audio].compactMap{$0}.filter{$0.isRunning}
 for child in children {child.interrupt()}
 try? panelPipe.fileHandleForWriting.close()
 let until=ProcessInfo.processInfo.systemUptime+1.5
 while children.contains(where:{$0.isRunning}) && ProcessInfo.processInfo.systemUptime<until {Thread.sleep(forTimeInterval:0.025)}
 for child in children where child.isRunning {kill(child.processIdentifier,SIGKILL)}
 let cleanup=run("/usr/bin/python3",["-I",root+"discover.py","--release-idle"])
 os_log("Mirror: ADB cleanup %{public}@",cleanup)
 }
}
extension Launcher {
 func refreshLock(_ state:Bool?) {
 guard !busy else{return}
 locked=state
 refreshPanelKey()
 }
 func layoutMenu(_ rect:NSRect) {
 let area=NSRect(x:rect.maxX-41,y:titleTop-31,width:38,height:30)
 if cap.frame != area {cap.dock(area)}
 if bar.isVisible && !cap.isVisible {cap.orderFrontRegardless()}
 }
 func setupPIN(_ target:String)->Data? {
 let a=NSAlert()
 a.messageText="设置 Touch ID 解锁"
 a.informativeText="仅适用于这台 S24 Ultra 的自动确认数字 PIN。请在本机输入两次。指纹验证后将尝试解锁一次，成功后仅在登录钥匙串保存密文。已登记的指纹均可使用。"
 let form=NSView(frame:NSRect(x:0,y:0,width:315,height:76))
 let f=PinField(frame:NSRect(x:0,y:43,width:315,height:28)),g=PinField(frame:NSRect(x:0,y:5,width:315,height:28))
 f.placeholderString="手机 PIN（4 至 6 位）";g.placeholderString="再次输入手机 PIN"
 for t in [f,g]{t.isAutomaticTextCompletionEnabled=false;form.addSubview(t)}
 a.accessoryView=form;a.addButton(withTitle:"验证并解锁");a.addButton(withTitle:"取消")
 f.nextKeyView=g;g.nextKeyView=a.buttons[0];a.window.initialFirstResponder=f
 app.activate(ignoringOtherApps:true)
 defer{f.stringValue="";g.stringValue=""}
 guard a.runModal() == .alertFirstButtonReturn else{return nil}
 var d=Data(f.stringValue.utf8);defer{d.resetBytes(in:0..<d.count)}
 guard PhoneLock.validPIN(d),f.stringValue==g.stringValue else{report("未保存","两次 PIN 需要一致，并且只包含 4 至 6 位数字。");return nil}
 do{return try MirrorVault.seal(d,target)}catch{report("无法使用安全隔区","未保存 PIN。");return nil}
 }
 @objc func forgetPIN(){
 guard !busy else{return}
 let a=NSAlert();a.messageText="从钥匙串移除 Mirror 保存的 PIN？";a.informativeText="不会修改手机密码。"
 a.addButton(withTitle:"取消");a.addButton(withTitle:"移除")
 if a.runModal() == .alertSecondButtonReturn && !MirrorVault.forget(){report("移除失败","请检查登录钥匙串。")}
 }
 @objc func lockTap(_ sender:NSMenuItem) {
 guard !busy,!panelPending,let was=locked,was == (sender.tag == 1),let proc=mirror,proc.isRunning,!switching else{return}
 dismissLockNotice()
 let dev=device,expected=usbID,epoch=routingEpoch
 lockRevision+=1;busy=true;panelKey.isEnabled=false
 func done(_ message:String?=nil) {
 lockRevision+=1;busy=false;refreshLock(locked)
 if let m=message {showLockNotice(m)}
 }
 func current()->Bool { !self.quitting && !self.switching && self.routingEpoch==epoch && proc.isRunning && self.device==dev }
 let restoreOff=was ? restoreAfterUnlock : false
 if !was {
 let dark=lastDark
 do { try panelPipe.fileHandleForWriting.write(contentsOf:Data([75])) }
 catch {done("连接已中断。");return}
 DispatchQueue.global(qos:.userInitiated).async {
 let ok=PhoneLock.confirmed(dev,expected,locked:true)
 DispatchQueue.main.async {
 guard current() else{done();return}
 self.locked=ok ? true : nil
 if ok {self.restoreAfterUnlock=dark}
 done(ok ? nil : "未确认锁屏，请检查手机。")
 }
 }
 return
 }
 guard current() else{done();return}
 let existing:Data?
 do{existing=try MirrorVault.get()}catch{done("无法读取登录钥匙串。");return}
 guard let payload=existing ?? self.setupPIN(expected),current() else{done();return}
 let wakeTime=ProcessInfo.processInfo.systemUptime
 do {try panelPipe.fileHandleForWriting.write(contentsOf:Data([87]))}
 catch {done("连接已中断。");return}
 let session=PhoneLock.Preparation()
 // Preparation and cleanup may both wait for completion. DispatchGroup supports multiple waiters.
 let reveal=DispatchGroup()
 DispatchQueue.global(qos:.userInitiated).async(group:reveal) {
 guard DispatchQueue.main.sync(execute:{current()}) else{return}
 PhoneLock.reveal(dev,expected)
 }
 let prep=DispatchGroup()
 DispatchQueue.global(qos:.userInitiated).async(group:prep) {
 guard DispatchQueue.main.sync(execute:{current()}) else{return}
 session.start(dev,expected,after:reveal)
 }
 app.activate(ignoringOtherApps:true)
 DispatchQueue.global(qos:.userInitiated).async {
 defer{session.close()}
 do{
 var raw=try MirrorVault.open(payload,expected)
 let authenticatedAt=ProcessInfo.processInfo.systemUptime
 defer{raw.resetBytes(in:0..<raw.count)}
 prep.wait();reveal.wait()
 let start=ProcessInfo.processInfo.systemUptime
 if session.response.isEmpty || start-wakeTime>2.5 {
 let woke=DispatchQueue.main.sync{()->Bool in
 guard current() else{return false}
 do{try self.panelPipe.fileHandleForWriting.write(contentsOf:Data([87]));return true}catch{return false}
 }
 guard woke else{DispatchQueue.main.async{done("连接已变化，未输入 PIN。")};return}
 }
 var phase="手机状态或连接发生变化，未输入 PIN。"
 var timing=PhoneLock.Timing(origin:authenticatedAt)
 timing.mark()
 let ok=PhoneLock.keyboard(dev,expected,raw,session:session,timing:&timing,phase:&phase,valid:{
 ProcessInfo.processInfo.systemUptime-start<20 && DispatchQueue.main.sync{current()}
 })
 timing.report(ok)
 let message=phase
 let stored = ok && (existing != nil || MirrorVault.save(payload))
 DispatchQueue.main.async {
 guard current() else{done();return}
 self.locked=ok ? false : nil
 if ok && restoreOff {self.setPanel(false)}
 done(!ok ? message : !stored ? "手机已解锁，但钥匙串未保存。":nil)
 }
 }catch{prep.wait();reveal.wait();DispatchQueue.main.async{done("未通过 Touch ID 验证或密钥不可用，未输入 PIN。")}}
 }
 }
}

signal(SIGPIPE,SIG_IGN)
let delegate=Launcher();app.delegate=delegate;app.setActivationPolicy(.regular);app.run()
