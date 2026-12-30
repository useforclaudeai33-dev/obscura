use obscura_js::runtime::ObscuraJsRuntime;
use serde_json::json;

fn runtime() -> ObscuraJsRuntime {
    let mut runtime = ObscuraJsRuntime::new();
    runtime.set_dom(obscura_dom::parse_html("<canvas id='canvas' width='2' height='2'></canvas>"));
    runtime.run_page_init();
    runtime
}

#[test]
fn canvas_operations_and_dimensions_validate_receivers_before_author_code() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => { const p=HTMLCanvasElement.prototype,c=document.getElementById('canvas'),out={};let touched=0;const forged={getAttribute(){touched++;return '3'},setAttribute(){touched++},get _ctx(){touched++;return null}};const fail=f=>{try{f();return false}catch(e){return e instanceof TypeError}};for(const name of ['getContext','toDataURL','toBlob']){const d=Object.getOwnPropertyDescriptor(p,name),f=d.value;out[name]={name:f.name,length:f.length,descriptor:[d.writable,d.enumerable,d.configurable],prototype:Object.hasOwn(f,'prototype'),construct:fail(()=>Reflect.construct(f,[])),invalid:fail(()=>Reflect.apply(f,forged,name==='toBlob'?[()=>{}]:['unknown']))};}for(const name of ['width','height']){const d=Object.getOwnPropertyDescriptor(p,name);out[name]={enumerable:d.enumerable,configurable:d.configurable,value:d.value===undefined,getLength:d.get.length,setLength:d.set.length,invalidGet:fail(()=>d.get.call(forged)),invalidSet:fail(()=>d.set.call(forged,{valueOf(){touched++;return 2}}))};}out.touched=touched;out.required=fail(()=>c.getContext());out.symbol=fail(()=>c.getContext(Symbol()));out.explicitUndefined=c.getContext(undefined);out.callback=fail(()=>c.toBlob(null));return out; })()"#).unwrap(), serde_json::from_str::<serde_json::Value>(r#"{"getContext": {"name": "getContext", "length": 1, "descriptor": [true, true, true], "prototype": false, "construct": true, "invalid": true}, "toDataURL": {"name": "toDataURL", "length": 0, "descriptor": [true, true, true], "prototype": false, "construct": true, "invalid": true}, "toBlob": {"name": "toBlob", "length": 1, "descriptor": [true, true, true], "prototype": false, "construct": true, "invalid": true}, "width": {"enumerable": true, "configurable": true, "value": true, "getLength": 0, "setLength": 1, "invalidGet": true, "invalidSet": true}, "height": {"enumerable": true, "configurable": true, "value": true, "getLength": 0, "setLength": 1, "invalidGet": true, "invalidSet": true}, "touched": 0, "required": true, "symbol": true, "explicitUndefined": null, "callback": true}"#).unwrap());
}

#[test]
fn canvas_serialization_preserves_context_selection_and_ignores_public_method_overrides() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => {const c=document.getElementById('canvas');c.width=2;c.height=2;const url=c.toDataURL();const before=!!c._ctx;let hook=0;c.getContext=()=>{hook++;throw Error('public getContext')};c.toDataURL=()=>{hook++;throw Error('public toDataURL')};const second=HTMLCanvasElement.prototype.toDataURL.call(c);const out={png:url.startsWith('data:image/png;base64,'),same:url===second,modeChosen:before,hook};delete c.getContext;delete c.toDataURL;const ctx=c.getContext('2d');ctx.fillStyle='red';ctx.fillRect(0,0,2,2);out.changed=c.toDataURL()!==url;return out;})()"#).unwrap(), json!({"png":true,"same":true,"modeChosen":false,"hook":0,"changed":true}));
}

#[test]
fn canvas_dimensions_follow_unsigned_conversion_and_share_the_backing_size() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => {
        const c=document.getElementById('canvas'),out=[];
        for(const value of [-1,-1.8,2**32,2**32+5,NaN,Infinity,-Infinity]) {
            c.width=value;c.height=value;out.push([c.width,c.height]);
        }
        for(const value of [1n,Symbol()]) {
            try { c.width=value;out.push(false); } catch(e) { out.push(e instanceof TypeError); }
        }
        c.width=-1;c.height=1;
        const ctx=c.getContext('2d');ctx.fillStyle='red';ctx.fillRect(299,0,1,1);
        out.push(Array.from(ctx.getImageData(299,0,1,1).data));
        for(const value of ['-0','\u00a02','\t+2junk','+2','2junk','2147483648','0x20','1e3','2147483647','-0.9','  -00junk','\v2','\u20032','+-0','--0','+','']) {
            c.setAttribute('width',value);out.push(c.width);
        }
        return out;
    })()"#).unwrap(), json!([[300,150],[300,150],[0,0],[5,5],[0,0],[0,0],[0,0],true,true,[255,0,0,255],0,300,2,2,2,300,0,1,2147483647,0,0,300,300,300,300,300,300]));
}

#[tokio::test(flavor = "current_thread")]
async fn canvas_blob_snapshots_pixels_before_queuing_its_callback() {
    let mut runtime = runtime();
    runtime.evaluate(r#"(() => {
        const c=document.getElementById('canvas'),ctx=c.getContext('2d');
        ctx.fillStyle='red';ctx.fillRect(0,0,2,2);
        globalThis.blobExpected=c.toDataURL().split(',')[1];
        globalThis.blobOrder=[];globalThis.blobResult=null;
        c.toDataURL=()=>{throw Error('public serialization override')};
        c.toBlob(async blob=>{
            blobOrder.push('callback');const data=new Uint8Array(await blob.arrayBuffer());
            blobResult={type:blob.type,bytes:btoa(String.fromCharCode(...data))};
        },'image/not-supported');
        ctx.clearRect(0,0,2,2);blobOrder.push('sync');
        Promise.resolve().then(()=>blobOrder.push('microtask'));
        const empty=document.createElement('canvas');empty.width=0;
        empty.toBlob(blob=>{globalThis.emptyBlobIsNull=blob===null});
    })()"#).unwrap();
    runtime.run_event_loop_bounded(30).await.unwrap();
    assert_eq!(runtime.evaluate("[blobOrder,blobResult.type,blobResult.bytes===blobExpected,emptyBlobIsNull]").unwrap(), json!([["sync","microtask","callback"],"image/png",true,true]));
}

#[test]
fn borrowed_canvas_operations_use_the_receivers_document_realm() {
    let mut runtime = runtime();
    runtime.set_url("http://example.com/");
    let frame = obscura_js::frame::FrameRealm::new(&mut runtime,77,0,"http://example.com/frame",
        "<canvas id='child' width='3' height='2'></canvas>").unwrap();
    frame.evaluate(&mut runtime,"(globalThis.childCanvas=document.getElementById('child'),true)").unwrap();
    assert_eq!(runtime.evaluate(r#"(() => {
        const child=__obscura_frameObjects[77].window.childCanvas,p=HTMLCanvasElement.prototype;
        const width=Object.getOwnPropertyDescriptor(p,'width');width.set.call(child,4);
        const ctx=p.getContext.call(child,'2d');ctx.fillStyle='red';ctx.fillRect(3,0,1,1);
        return [width.get.call(child),ctx.canvas===child,Array.from(ctx.getImageData(3,0,1,1).data),
            p.toDataURL.call(child).startsWith('data:image/png;base64,'),document.getElementById('canvas').width];
    })()"#).unwrap(),json!([4,true,[255,0,0,255],true,2]));
}

#[test]
fn canvas_dimensions_do_not_call_author_replaced_parsing_functions() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => {
        const c=document.getElementById('canvas');
        c.setAttribute('width','16suffix');c.setAttribute('height','\t+2junk');
        const exec=RegExp.prototype.exec,numberParse=Number.parseInt,parse=globalThis.parseInt;
        try {
            RegExp.prototype.exec=Number.parseInt=globalThis.parseInt=()=>{throw Error('Author parser called')};
            return [c.width,c.height];
        } finally {
            RegExp.prototype.exec=exec;Number.parseInt=numberParse;globalThis.parseInt=parse;
        }
    })()"#).unwrap(),json!([16,2]));
}

#[test]
fn empty_canvas_dimensions_do_not_read_string_prototype_indices() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => {
        const c=document.getElementById('canvas');
        c.setAttribute('width','');c.setAttribute('height','\t ');
        const zero=Object.getOwnPropertyDescriptor(String.prototype,'0');
        const two=Object.getOwnPropertyDescriptor(String.prototype,'2');
        try {
            for(const key of ['0','2'])Object.defineProperty(String.prototype,key,{configurable:true,get(){throw Error('Author index read')}});
            return [c.width,c.height];
        } finally {
            if(zero)Object.defineProperty(String.prototype,'0',zero);else delete String.prototype[0];
            if(two)Object.defineProperty(String.prototype,'2',two);else delete String.prototype[2];
        }
    })()"#).unwrap(),json!([300,150]));
}

/// Drawing nobody reads is only noted down. What it depended on at the time,
/// not what a script changed afterwards, decides the pixels it gives later.
#[test]
fn canvas_drawing_read_late_matches_drawing_read_at_once() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => {
        const draw = (early) => {
            const c = document.createElement('canvas'); c.width = 24; c.height = 16;
            const x = c.getContext('2d');
            const read = () => { if (early) x.getImageData(0, 0, 1, 1); };
            read();
            const g = x.createRadialGradient(8, 8, 0, 8, 8, 9);
            g.addColorStop(0, '#ff0000'); g.addColorStop(1, 'rgba(0,0,255,0.2)');
            x.fillStyle = g; x.fillRect(0, 0, 20, 16); read();
            g.addColorStop(0.5, '#00ff00');
            x.globalAlpha = 0.5; x.fillStyle = 'white'; x.fillRect(3, 3, 5, 5); read();
            x.globalAlpha = 1; x.beginPath(); x.moveTo(1, 1); x.lineTo(20, 2); x.lineTo(9, 14);
            x.fill(); x.lineTo(23, 15); x.strokeStyle = 'blue'; x.stroke(); read();
            x.save(); x.beginPath(); x.rect(10, 4, 6, 6); x.clip(); x.fillText('ab', 9, 11); x.restore();
            x.clearRect(2, 12, 4, 2); x.fillStyle = 'black';
            return x;
        };
        const pixels = (x) => x.getImageData(0, 0, 24, 16).data.join();
        const late = draw(false), wrapped = [];
        late.fillRect = () => wrapped.push('fillRect');
        const data = pixels(late), other = document.createElement('canvas');
        const copy = other.getContext('2d'); copy.drawImage(draw(false).canvas, 0, 0);
        const direct = document.createElement('canvas').getContext('2d'); direct.drawImage(draw(true).canvas, 0, 0);
        return [data === pixels(draw(true)), new Set(data.split(',')).size > 4, late.fillStyle, wrapped,
            other.toDataURL() === direct.canvas.toDataURL(), draw(false).canvas.toDataURL() === draw(true).canvas.toDataURL()];
    })()"#).unwrap(), json!([true, true, "black", [], true, true]));
}

#[cfg(not(feature = "render"))]
#[test]
fn canvas_drawing_nobody_reads_costs_no_pixels() {
    let mut runtime = runtime();
    assert_eq!(runtime.evaluate(r#"(() => {
        const c = document.createElement('canvas'); c.width = c.height = 4096;
        const x = c.getContext('2d');
        for (let i = 0; i < 2000; i++) x.fillRect(i, i, 2000, 2000);
        const kept = x._pixels === null && x._pending.length;
        x.fillStyle = '#123456'; x.fillRect(0, 0, 4096, 4096);
        const covered = x._pending.length; x.clearRect(0, 0, 4096, 4096);
        const small = document.createElement('canvas'); small.width = small.height = 8;
        const y = small.getContext('2d');
        for (let i = 0; i < 500; i++) y.fillRect(0, 0, 1, 1);
        return [kept, covered, x._pending.length, y._pending];
    })()"#).unwrap(), json!([2000, 1, 0, null]));
}
