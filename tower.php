<?php
// SSH forced command. Only constant commands, or a validated Docker name.
set_time_limit(10);
$r=json_decode(fgets(STDIN,2048),true);
function reply($data){echo json_encode($data,JSON_INVALID_UTF8_SUBSTITUTE),"\n";exit;}
function lines($cmd){
    exec('/usr/bin/timeout 6 /usr/bin/docker '.$cmd.' 2>&1',$out,$rc);
    if($rc) reply(['error'=>'docker_unavailable']);
    return $out;
}
// Read-only inventory and externally approved host actions. All child arguments
// are arrays. No shell expansion, client-selected paths or raw command output.
const TB_SERVICES = ['ntpd'=>'ntpd','avahidaemon'=>'avahi-daemon'];
const TB_TICKET = '/run/towerbridge-host.approved';

function tbRun(array $argv, int $seconds=2, bool $write=false): array {
    $spec = [0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['file','/dev/null','w']];
    $process = @proc_open(['/usr/bin/timeout','-k','1',(string)$seconds,...$argv],
        $spec, $pipes, '/', ['PATH'=>'/usr/sbin:/usr/bin:/sbin:/bin','HOME'=>'/root','LC_ALL'=>'C']);
    if (!is_resource($process)) throw new RuntimeException('unavailable');
    $output = stream_get_contents($pipes[1], 524289);
    fclose($pipes[1]);
    $code = proc_close($process);
    if ($output === false || strlen($output)>524288 || $code!==0)
        throw new RuntimeException($write ? 'outcome_unknown' : 'unavailable');
    return $output==='' ? [] : explode("\n",rtrim($output,"\r\n"));
}

function tbValidName(string $kind, $name): bool {
    if (!is_string($name)) return false;
    return match ($kind) {
        'docker'=>preg_match('/\A[A-Za-z0-9][A-Za-z0-9_.-]{0,80}\z/',$name)===1,
        'vm'=>preg_match('/\A[A-Za-z0-9][A-Za-z0-9_. -]{0,79}[A-Za-z0-9_.-]?\z/',$name)===1 && trim($name)===$name,
        'service'=>isset(TB_SERVICES[$name]),
        default=>false
    };
}

// Docker timestamps are generated outside the application's log text. Return
// only the normalized UTC stamp and fixed classifications, never message data.
function tbEvent(string $line): array {
    $ts=null;
    if (preg_match('/\A([0-9]{4})-([01][0-9])-([0-3][0-9])T([0-2][0-9]):([0-5][0-9]):([0-5][0-9])(?:\.([0-9]{1,9}))?Z /',$line,$m)
        && checkdate((int)$m[2],(int)$m[3],(int)$m[1]) && (int)$m[4]<24) {
        $ts=substr($line,0,19).'.'.str_pad($m[7]??'',9,'0').'Z';
        $line=substr($line,strlen($m[0]));
    }
    $text=strtolower(substr($line,0,8192));
    $severity=match (true) {
        (bool)preg_match('/\b(fatal|panic|critical|crit|emerg|alert)\b/',$text)=>'critical',
        (bool)preg_match('/\b(error|err|failure|failed|exception|denied|timed out|timeout|oom)\b/',$text),
            str_contains($text,'"ok": false'), str_contains($text,'"ok":false')=>'error',
        (bool)preg_match('/\b(warn|warning|retrying|degraded|unhealthy)\b/',$text)=>'warning',
        (bool)preg_match('/\b(debug|trace)\b/',$text)=>'debug',
        (bool)preg_match('/\b(info|notice|started|ready|success)\b/',$text),
            str_contains($text,'"ok": true'), str_contains($text,'"ok":true')=>'info',
        default=>'unknown'
    };
    $category='other';
    foreach ([
        'memory'=>'out of memory|oom|memory limit',
        'storage'=>'no space left|disk full|read.only file system|input.output error|enospc',
        'rate_limit'=>'rate.limit|too many requests|\b429\b',
        'auth'=>'unauthori[sz]ed|forbidden|authentication|login|\b401\b|\b403\b',
        'permission'=>'permission denied|access denied|eacces',
        'tls'=>'\btls\b|certificate|\bssl\b|\bx509\b',
        'dns'=>'\bdns\b|name resolution|no such host|enotfound',
        'timeout'=>'timeout|timed out|deadline exceeded',
        'network'=>'connection|network|unreachable|broken pipe|econnrefused',
        'database'=>'database|sqlite|postgres|mysql|deadlock',
        'health'=>'health|readiness|liveness',
        'lifecycle'=>'start(ed|ing)|shutdown|stopping|stopped|restarting|exited|ready'
    ] as $key=>$pattern) {
        if (preg_match('/'.$pattern.'/',$text)) { $category=$key; break; }
    }
    return compact('ts','severity','category');
}

function tbEventPage(string $bytes, int $offset): array {
    $truncated=strlen($bytes)>262144;
    if ($truncated) {
        // Keep only whole lines at the newest end of the bounded window.
        $bytes=substr($bytes,-262145);
        $cut=strpos($bytes,"\n");
        $bytes=$cut===false?'':substr($bytes,$cut+1);
    }
    $lines=$bytes===''?[]:explode("\n",$bytes);
    if ($lines && end($lines)==='') array_pop($lines);
    if (count($lines)>500) {
        $truncated=true;
        $lines=array_slice($lines,-500);
    }
    $all=array_map('tbEvent',$lines);
    usort($all,fn($a,$b)=>strcmp($a['ts']??'~',$b['ts']??'~'));
    $total=count($all);
    $rows=array_slice($all,$offset,40);
    $next=min($total,$offset+count($rows));
    $more=$next<$total;
    return compact('total','rows','next','more','truncated');
}

function tbEvents(array $r): array {
    $name=$r['name']??'';
    $offset=$r['offset']??0;
    if (!tbValidName('docker',$name)) throw new RuntimeException('name');
    if (!is_int($offset) || $offset<0 || $offset>100000) throw new RuntimeException('offset');
    $spec=[0=>['file','/dev/null','r'],1=>['pipe','w'],2=>['redirect',1]];
    $process=@proc_open(['/usr/bin/timeout','-k','1','5','/usr/bin/docker',
        'logs','--timestamps','--tail','501',$name],$spec,$pipes,'/',
        ['PATH'=>'/usr/sbin:/usr/bin:/sbin:/bin','HOME'=>'/root','LC_ALL'=>'C']);
    if (!is_resource($process)) throw new RuntimeException('unavailable');
    $bytes=stream_get_contents($pipes[1],4194305);
    fclose($pipes[1]);
    $code=proc_close($process);
    if ($bytes!==false && strlen($bytes)>4194304) throw new RuntimeException('log_limit');
    if ($bytes===false || $code!==0) throw new RuntimeException('unavailable');
    return tbEventPage($bytes,$offset);
}

function tbServices(): array {
    $found = array_fill_keys(array_keys(TB_SERVICES), []);
    foreach (glob('/proc/[0-9]*/comm') as $path) {
        $service = array_search(trim((string)@file_get_contents($path)), TB_SERVICES, true);
        if ($service===false) continue;
        $dir = dirname($path);
        if (@readlink($dir.'/ns/pid') !== @readlink('/proc/self/ns/pid')) continue;
        if (@readlink($dir.'/exe') !== '/usr/sbin/'.TB_SERVICES[$service]) continue;
        $found[$service][]=(int)basename($dir);
    }
    $rows=[];
    foreach ($found as $name=>$pids) {
        sort($pids);
        $rows[]=['name'=>$name,'state'=>$pids?'running':'stopped','pids'=>$pids];
    }
    return $rows;
}

function tbUpdate(array $cache, string $image): string {
    if (str_starts_with($image,'sha256:') || str_contains($image,'@')) return 'unknown';
    if (!str_contains($image,'/')) $image='library/'.$image;
    if (!str_contains(basename($image),':')) $image.=':latest';
    $item=$cache[$image]??null;
    if (!is_array($item) || !in_array($item['status']??null,['true','false'],true)
        || empty($item['local']) || empty($item['remote'])) return 'unknown';
    return $item['local']===$item['remote'] ? 'current' : 'available';
}

function tbInventory(array $r): array {
    $offset=$r['offset']??0;
    if (!is_int($offset) || $offset<0 || $offset>100000) throw new RuntimeException('offset');
    $rows=[]; $info=[];
    switch ($r['kind']??'') {
        case 'updates':
            $path='/var/lib/docker/unraid-update-status.json';
            $raw=@file_get_contents($path,false,null,0,4194305);
            if ($raw===false || strlen($raw)>4194304 || !is_array($cache=json_decode($raw,true)))
                throw new RuntimeException('cache_unavailable');
            $info=['cache_mtime'=>filemtime($path),'counts'=>['available'=>0,'current'=>0,'unknown'=>0]];
            foreach (tbRun(['/usr/bin/docker','ps','-a','--format','{{.Names}} {{.Image}}']) as $line) {
                [$name,$image]=array_pad(explode(' ',$line,2),2,'');
                $status=tbUpdate($cache,$image);
                $info['counts'][$status]++;
                $rows[]=['name'=>$name,'update'=>$status];
            }
            $priority=['available'=>0,'current'=>1,'unknown'=>2];
            usort($rows,fn($a,$b)=>[$priority[$a['update']],$a['name']]<=>[$priority[$b['update']],$b['name']]);
            break;
        case 'vm':
            foreach (tbRun(['/usr/bin/virsh','list','--all']) as $line) {
                if (preg_match('/^\s*(?:[0-9]+|-)\s+(.+?)\s{2,}(\S.*)$/',$line,$m))
                    $rows[]=['name'=>trim($m[1]),'state'=>trim($m[2])];
            }
            break;
        case 'service':
            $rows=tbServices();
            break;
        case 'storage':
            foreach (file('/proc/self/mounts',FILE_IGNORE_NEW_LINES) as $mount) {
                [, $dir,$type]=explode(' ',$mount,4);
                if (!preg_match('#\A/mnt/[a-zA-Z0-9_.-]+\z#',$dir) ||
                    !in_array($type,['xfs','ext4','btrfs','zfs','reiserfs'],true)) continue;
                $total=@disk_total_space($dir); $free=@disk_free_space($dir);
                if ($total!==false && $free!==false)
                    $rows[]=['path'=>$dir,'fs'=>$type,'total_mib'=>(int)($total/1048576),'free_mib'=>(int)($free/1048576)];
            }
            break;
        default: throw new RuntimeException('kind');
    }
    return $info+['total'=>count($rows),'rows'=>array_slice($rows,$offset,40),'untrusted'=>true];
}

function tbPlan(array $r): array {
    $role=$r['role']??'';
    if (!in_array($role,['codex','chatgpt'],true)) throw new RuntimeException('denied');
    $kind=$r['kind']??''; $action=$r['action']??''; $name=$r['name']??'';
    if (!is_string($kind) || !tbValidName($kind,$name) ||
        !in_array($action,['start','stop','restart'],true)) throw new RuntimeException('invalid');
    if ($kind==='docker') {
        if (preg_match('/towerbridge|mail|smtp|tunnel|proxy|n8n|jellyfin/i',$name))
            throw new RuntimeException('protected');
        $fmt='{{.Id}} {{.Name}} {{.State.Status}} {{.State.StartedAt}} {{.HostConfig.Privileged}} {{.HostConfig.AutoRemove}}';
        $line=tbRun(['/usr/bin/docker','inspect','--type','container','--format',$fmt,$name])[0]??'';
        $parts=explode(' ',$line);
        if (count($parts)!==6 || $parts[1]!=='/'.$name || !preg_match('/\A[a-f0-9]{64}\z/',$parts[0]))
            throw new RuntimeException('target_changed');
        if ($parts[4]!=='false' || $parts[5]!=='false') throw new RuntimeException('protected');
        [$id,,$state,$generation]=$parts;
    } elseif ($kind==='vm') {
        $id=tbRun(['/usr/bin/virsh','domuuid',$name])[0]??'';
        if (!preg_match('/\A[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}\z/',$id) ||
            (tbRun(['/usr/bin/virsh','domname',$id])[0]??null)!==$name)
            throw new RuntimeException('target_changed');
        $state=tbRun(['/usr/bin/virsh','domstate',$id])[0]??'';
        $generation=tbRun(['/usr/bin/virsh','domid',$id])[0]??'';
    } else {
        $svc=array_column(tbServices(),null,'name')[$name];
        $id='/etc/rc.d/rc.'.$name;
        $state=$svc['state'];
        $st=@lstat($id);
        if (!$st || ($st['mode']&0170000)!==0100000 || $st['uid']!==0 || ($st['mode']&0022) || !is_executable($id))
            throw new RuntimeException('protected');
        $generation=implode(',',$svc['pids']).':'.hash_file('sha256',$id);
    }
    $before=$action==='start'?['created','exited','shut off','stopped']:['running'];
    if (!in_array($state,$before,true)) throw new RuntimeException('state_conflict');
    return compact('role','kind','action','name','id','state','generation');
}

function tbCommand(array $plan): array {
    ['kind'=>$kind,'action'=>$action,'id'=>$id]=$plan;
    return match ($kind) {
        'docker'=>$action==='start'?['/usr/bin/docker','start',$id]:
            ['/usr/bin/docker',$action,'--timeout=-1',$id],
        'vm'=>['/usr/bin/virsh',['start'=>'start','stop'=>'shutdown','restart'=>'reboot'][$action],$id],
        'service'=>[$id,$action]
    };
}

function tbApprove(array $plan, string $fingerprint): array {
    if (!hash_equals(hash('sha256',json_encode($plan)),$fingerprint)) throw new RuntimeException('target_changed');
    umask(0077);
    if (is_file(TB_TICKET)) {
        $old=@fopen(TB_TICKET,'r');
        if (!$old || !flock($old,LOCK_EX|LOCK_NB)) throw new RuntimeException('existing_ticket');
        $st=fstat($old); $entry=lstat(TB_TICKET);
        if (!$st || !$entry || $entry['ino']!==$st['ino'] || $entry['dev']!==$st['dev'] ||
            ($st['mode'] & 0177777)!==0100600 || $st['uid']!==0 || $st['nlink']!==1)
            throw new RuntimeException('existing_ticket');
        $ticket=json_decode(fread($old,2048),true);
        if (tbValidTicket($ticket,$ticket['plan']??[],hrtime(true)) || !unlink(TB_TICKET))
            throw new RuntimeException('existing_ticket');
        fclose($old);
    }
    $fd=@fopen(TB_TICKET,'x');
    if (!$fd) throw new RuntimeException('existing_ticket');
    $text=json_encode(['plan'=>$plan,'issued'=>hrtime(true)]);
    if (!flock($fd,LOCK_EX|LOCK_NB) || fwrite($fd,$text)!==strlen($text) || !fflush($fd))
        throw new RuntimeException('ticket_failed');
    fclose($fd);
    return ['approved'=>true,'valid_seconds'=>60];
}

function tbValidTicket($ticket,array $plan,int $now): bool {
    return in_array($plan['role']??null,['codex','chatgpt'],true) &&
        is_array($ticket) && ($ticket['plan']??null)===$plan &&
        is_int($ticket['issued']??null) && $ticket['issued']>0 &&
        $ticket['issued']<=$now && $now-$ticket['issued']<=60000000000;
}

function tbManage(array $r): array {
    // The SSH key is restricted to this script without arguments. Issuance
    // requires an independent administrator session and never uses MCP input.
    if (array_diff(array_keys($r),['op','role','kind','action','name']) ||
        !in_array($r['role']??null,['codex','chatgpt'],true)) throw new RuntimeException('denied');
    $path=TB_TICKET;
    $fd=@fopen($path,'r');
    if (!$fd || !flock($fd,LOCK_EX|LOCK_NB)) throw new RuntimeException('approval_required');
    $st=fstat($fd);
    if (!$st || ($st['mode'] & 0177777)!==0100600 || $st['uid']!==0 || $st['nlink']!==1 || $st['size']>2048)
        throw new RuntimeException('approval_required');
    $ticket=json_decode(fread($fd,2048),true);
    if (($ticket['plan']['role']??null)!==$r['role']) throw new RuntimeException('approval_required');
    $plan=tbPlan($r);
    clearstatcache(true,$path);
    $entry=@lstat($path);
    if (!$entry || $entry['ino']!==$st['ino'] || $entry['dev']!==$st['dev'] ||
        !tbValidTicket($ticket,$plan,hrtime(true)) || !unlink($path))
        throw new RuntimeException('approval_required');
    tbRun(tbCommand($plan),5,true);
    return ['accepted'=>true,'verification_required'=>true,'retry'=>false];
}

// The administrative CLI is unreachable via the forced SSH command.
if ($argc===2 && in_array($argv[1],['--plan','--approve'],true)) {
    try {
        $plan=tbPlan($r);
        if ($argv[1]==='--plan') reply(['plan'=>$plan,'fingerprint'=>hash('sha256',json_encode($plan))]);
        reply(tbApprove($plan,$r['fingerprint']??''));
    } catch (RuntimeException $e) { reply(['error'=>$e->getMessage()]); }
}
switch($r['op']??''){
case 'tv_discover':
    $rows=[];
    foreach (['_googlecast','_androidtvremote2','_adb-tls-connect','_adb-tls-pairing'] as $type) {
        try {
            $lines=tbRun(['/usr/bin/avahi-browse','-rtp',$type.'._tcp'],2);
        } catch (RuntimeException $e) { reply(['error'=>'mdns_unavailable']); }
        foreach ($lines as $line) {
            $v=explode(';',$line,10);
            if (count($v)!==10 || $v[0]!=='=' || $v[1]!=='br0' || $v[2]!=='IPv4'
                || $v[4]!==$type.'._tcp' || $v[5]!=='local'
                || !filter_var($v[7],FILTER_VALIDATE_IP,FILTER_FLAG_IPV4)
                || !str_starts_with($v[7],'192.0.2.') || count($rows)>=64) continue;
            $row=['ip'=>$v[7],'type'=>$type,'port'=>(int)$v[8]];
            if ($type==='_androidtvremote2') $row['name']=substr(str_replace('\\032',' ',$v[3]),0,96);
            if ($type==='_googlecast') {
                foreach (['id'=>'cast_id','md'=>'model','fn'=>'name'] as $key=>$field)
                    if (preg_match('/"'.$key.'=([^"]{1,96})"/',$v[9],$m)) $row[$field]=$m[1];
            }
            $rows[]=$row;
        }
    }
    reply(['rows'=>$rows]);
case 'inventory':
case 'manage':
    try { reply($r['op']==='inventory'?tbInventory($r):tbManage($r)); }
    catch (RuntimeException $e) { reply(['error'=>$e->getMessage(),'retry'=>false]); }
case 'events':
    try { reply(tbEvents($r)); }
    catch (RuntimeException $e) { reply(['error'=>$e->getMessage()]); }
case 'processes':
    exec('/usr/bin/ps -eo pid,pcpu,rss,comm --sort=-pcpu | /usr/bin/head -n 26',$out);
    reply(['rows'=>$out,'untrusted'=>true]);
case 'network':
    exec('/usr/sbin/ip -br link show | /usr/bin/head -n 24',$out);
    reply(['interfaces'=>array_map(fn($line)=>array_slice(preg_split('/\s+/',trim($line)),0,2),$out)]);
case 'detail':
    $name=$r['name']??'';
    if(!is_string($name)||!preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}\z/',$name)) reply(['error'=>'name']);
    $out=lines("inspect --type container --format '{{.State.Status}} {{.RestartCount}} {{.HostConfig.RestartPolicy.Name}} {{.HostConfig.Privileged}} {{.HostConfig.Memory}} {{.HostConfig.ReadonlyRootfs}}' ".escapeshellarg($name));
    reply(array_combine(['state','restarts','policy','privileged','memory_limit','read_only'],explode(' ',$out[0])));
case 'restart_lab':
    // One approval per execution. No arbitrary container names or parameters.
    $ticket='/run/towerbridge-lab.approved';
    $fd=@fopen($ticket,'r');
    if(!$fd||!flock($fd,LOCK_EX|LOCK_NB))reply(['error'=>'approval_required']);
    $st=fstat($fd);
    if($st['uid']!==0||($st['mode']&0777)!==0600||$st['mtime']<time()-60||
       trim(fread($fd,80))!=='restart towerbridge-lab'||!unlink($ticket))reply(['error'=>'approval_required']);
    exec('/usr/bin/timeout 7 /usr/bin/docker restart -t 2 towerbridge-lab 2>&1',$out,$rc);
    reply($rc?['error'=>'outcome_unknown']:['restarted'=>'towerbridge-lab']);
case 'summary':
    preg_match('/MemAvailable:\s+(\d+)/',file_get_contents('/proc/meminfo'),$m);
    $states=lines("ps -a --format '{{.State}}'");
    reply(['os'=>trim(file_get_contents('/etc/unraid-version')),'load'=>sys_getloadavg(),
        'available_mb'=>intval($m[1]/1024),'uptime_s'=>intval(file_get_contents('/proc/uptime')),
        'cache_free_gb'=>round(disk_free_space('/mnt/cache')/1073741824,1),
        'docker'=>array_count_values($states),'vm'=>array_map('trim',array_filter(explode("\n",trim(shell_exec('/usr/bin/timeout 3 /usr/bin/virsh list --name')??''))))]);
case 'docker':
    $out=lines("ps -a --format '{{.Names}} {{.State}} {{.HealthStatus}}'");
    $off=max(0,min(100000,(int)($r['offset']??0)));
    reply(['total'=>count($out),'rows'=>array_slice($out,$off,40)]);
case 'logs':
    $name=$r['name']??'';
    if(!is_string($name)||!preg_match('/\A[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}\z/',$name)) reply(['error'=>'name']);
    // Emit severity counts only. Untrusted log text never reaches the model.
    $f=popen('/usr/bin/timeout 5 /usr/bin/docker logs --tail 500 '.escapeshellarg($name).' 2>&1 | /usr/bin/head -c 262144','r');
    $s=stream_get_contents($f);pclose($f);
    if(str_contains($s,'Error response from daemon'))reply(['error'=>'unavailable']);
    $counts=[];
    foreach(['error','warn','fatal','timeout','failed'] as $k)$counts[$k]=substr_count(strtolower($s),$k);
    reply(['lines'=>substr_count($s,"\n"),'hits'=>$counts,'limit'=>strlen($s)>=262144]);
case 'usage':
    reply(['rows'=>array_slice(lines("stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}'"),0,80)]);
default: reply(['error'=>'denied']);
}
