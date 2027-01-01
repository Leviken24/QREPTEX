import json,pty,os,time,sys
o=[]
for c in ["files old/nginx.conf shop/nginx.conf","scan shop","fix shop --write","files old/nginx.conf shop/nginx.conf"]:
    b=b"";t=time.time();pid,fd=pty.fork()
    if pid==0: os.execvp("python3",["python3","-m","qryptex",*c.split()])
    while 1:
        try: d=os.read(fd,4096)
        except OSError: break
        if not d: break
        b+=d
    st=os.waitpid(pid,0)[1]>>8; o.append({"cmd":"qryptex "+c,"out":b.decode().replace("\r\n","\n"),"sec":round(time.time()-t,2),"exit":st}); print(o[-1]["cmd"],st,o[-1]["sec"]);print(b.decode())
json.dump(o,open("term.json","w"))
