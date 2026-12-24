"""The hold desk without a database: durability, restart, limits. Clocks move only here."""
import errno,fcntl,json,os,subprocess,sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from internal.runtime import a13_hold_desk as m
from internal.runtime.a13_hold_desk import Desk,DeskUnavailable,work

def hold(job='job-1',lease=2000,**kw):return {'tenant':'t','subject':'s','job':job,'generation':1,'leaseUntil':lease,**kw}
class DeskTest(unittest.TestCase):
    def setUp(self):
        self._tmp=tempfile.TemporaryDirectory();self.path=Path(self._tmp.name)/'a13';self.path.mkdir(mode=0o700)
        self.desk=Desk(self.path,'a13');self.t=1000.0;self.rounds=[]
    def tearDown(self):self.desk.close();self._tmp.cleanup()
    def run_until(self,end,answer=lambda job,at:'stopped',desk=None):
        def ask(some,left):
            self.assertGreater(left(),0);self.rounds.append((self.t,[x[1][2] for x in some]));return [answer(x[1][2],self.t) for x in some]
        def sleep(s):self.t+=max(s,.001)
        return work(desk or self.desk,ask,lambda:self.t>=end,poll=60,again=5,largest=50,wall=lambda:self.t,steady=lambda:self.t,sleep=sleep)
    def metrics(self):return json.loads((self.path/'metrics.json').read_text())
    def refused(self,code,call):
        with self.assertRaises(DeskUnavailable) as e:call()
        self.assertEqual(str(e.exception),code)
    def test_same_hold_is_one_entry_and_keeps_its_lease(self):
        self.desk.enter(hold());self.desk.enter(hold());self.assertEqual(len(self.desk.entries()[0]),1)
        self.refused('desk entry differs',lambda:self.desk.enter(hold(lease=3000)))
    def test_only_exact_holds(self):
        for bad in ({**hold(),'x':1},{},None,hold(job='../x'),hold(job=''),hold(generation=0),hold(generation=True),hold(role='A01'),hold(lease=0),hold(lease='9')):self.refused('desk entry',lambda:self.desk.enter(bad))
        path=self.path.parent/'role';path.mkdir(mode=0o700);role=Desk(path,'role');self.refused('desk entry',lambda:role.enter(hold(role='A13')));role.enter(hold(role='A01'));role.enter(hold(role='A02'));self.assertEqual(len(role.entries()[0]),2);role.close()
    def test_directory_must_be_private(self):
        self.path.chmod(0o755);self.refused('desk directory',lambda:Desk(self.path,'a13'));self.path.chmod(0o700)
        link=self.path.parent/'link';link.symlink_to(self.path);self.refused('desk directory',lambda:Desk(link,'a13'));self.refused('desk directory',lambda:Desk(self.path/'none','a13'))
    def test_full_disk_leaves_nothing_and_is_reported(self):
        for name in ('write','fsync','link'):
            with patch.object(m.os,name,side_effect=OSError(errno.ENOSPC,'full')):self.refused('desk write',lambda:self.desk.enter(hold()))
            self.assertEqual(os.listdir(self.path),['writers'])
        with patch.object(m.os,'write',return_value=3):self.refused('desk write',lambda:self.desk.enter(hold()))
    def test_most_entries(self):
        with patch.object(m,'MOST',2):
            self.desk.enter(hold('a'));self.desk.enter(hold('b'));self.refused('desk full',lambda:self.desk.enter(hold('c')));self.desk.enter(hold('a'))
    def test_foreign_files_are_counted_never_asked_never_deleted(self):
        self.desk.enter(hold());name=next(iter(self.desk.entries()[0]))
        (self.path/('0'*64+'.json')).write_bytes((self.path/name).read_bytes());(self.path/('1'*64+'.json')).write_text('{');(self.path/('2'*64+'.json')).symlink_to(self.path/name);(self.path/'x').write_text('x');(self.path/'.part-1').write_text('{')
        before=sorted(os.listdir(self.path));self.run_until(1001);self.assertEqual(self.rounds,[(1000.0,['job-1'])]);self.assertEqual(self.metrics()['unreadable'],4)
        self.assertEqual(sorted(set(os.listdir(self.path))-{'metrics.json'}),before)
    def test_leaves_only_after_a_final_answer(self):
        for word in ('released','replay','settled','closed'):
            self.desk.enter(hold());total=self.run_until(self.t+1,lambda *_:word);self.assertEqual(self.desk.entries(),({},0));self.assertEqual(total[word],1)
        for word in ('stopped','unconfirmed','busy','late','missing','claimed'):
            self.desk.enter(hold());self.run_until(self.t+1,lambda *_:word);self.assertEqual(len(self.desk.entries()[0]),1)
    def test_entry_before_its_hold_is_kept_until_the_lease_is_over(self):
        # Asked before the hold exists, then the hold is made: it is still given back.
        self.desk.enter(hold(lease=1100));self.run_until(1400,lambda job,at:'missing' if at<1050 else 'stopped' if at<1101 else 'released');self.assertEqual(self.metrics()['released'],1)
        # Never made: no date ends it, only the database's own closing.
        self.desk.enter(hold('never',lease=1500));self.run_until(9000,lambda *_:'missing');self.assertEqual((self.metrics()['missing'],self.metrics()['waiting']),(1,1))
        self.run_until(9100,lambda *_:'closed');self.assertEqual((self.metrics()['closed'],self.metrics()['missing'],self.metrics()['waiting']),(1,0,0))
    def test_wall_clock_has_no_say(self):
        for jump in (-10**6,10**6):
            self.desk.enter(hold('j'+str(jump),lease=2000));asked=[]
            def ask(some,left):asked.append(self.t);return ['missing']*len(some)
            def sleep(s):self.t+=max(s,.001)
            start=self.t;work(self.desk,ask,lambda:self.t>=start+400,poll=60,again=5,largest=50,wall=lambda:self.t+(jump if self.t>start+100 else 0),steady=lambda:self.t,sleep=sleep)
            self.assertEqual(len(self.desk.entries()[0]),1);self.assertLessEqual(max(b-a for a,b in zip(asked,asked[1:])),65);self.run_until(self.t+1,lambda *_:'closed')
    def test_claimed_is_kept_counted_and_asked_hourly(self):
        self.desk.enter(hold(lease=1100));self.run_until(1000+7300,lambda *_:'claimed');self.assertEqual(len(self.rounds),3)
        self.assertEqual((self.metrics()['claimed'],self.metrics()['oldestClaimedSecondsAfterLease']>7000),(1,True));self.run_until(self.t+1,lambda *_:'settled');self.assertEqual((self.metrics()['settled'],self.metrics()['claimed']),(1,0))
    def writers(self,holds,most=10000):
        """Real processes that all start their entry at the same moment."""
        code="import sys,json,time\nfrom pathlib import Path\nfrom internal.runtime import a13_hold_desk as m\nm.MOST=int(sys.argv[3]);d=m.Desk(sys.argv[1],'a13');print('ready',flush=True)\nsys.stdin.readline()\ntry:d.enter(json.loads(sys.argv[2]));print('in')\nexcept m.DeskUnavailable as e:print(e)"
        all=[subprocess.Popen([sys.executable,'-B','-c',code,str(self.path),json.dumps(h),str(most)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True) for h in holds]
        for p in all:self.assertEqual(p.stdout.readline(),'ready\n')
        for p in all:p.stdin.write('go\n');p.stdin.flush()
        return [p.communicate(timeout=60)[0].strip() for p in all]
    def test_many_writers_one_hold_one_lease(self):
        said=self.writers([hold(lease=2000+i) for i in range(12)]);self.assertEqual((said.count('in'),said.count('desk entry differs')),(1,11))
        self.assertEqual([x[2] for x in self.desk.entries()[0].values()],[2000+said.index('in')])
    def test_many_writers_never_pass_the_limit(self):
        said=self.writers([hold('j'+str(i)) for i in range(12)],most=5);self.assertEqual((said.count('in'),said.count('desk full')),(5,7));self.assertEqual(len(self.desk.entries()[0]),5)
        self.assertEqual([x for x in os.listdir(self.path) if x.startswith('.')],[])
    def test_blocked_writer_loses_nothing(self):
        self.desk.enter(hold());(name,entry),=self.desk.entries()[0].items();fd=os.open(self.path/'writers',os.O_RDWR);fcntl.flock(fd,fcntl.LOCK_EX)
        with patch.object(m,'TURN',.05):
            self.refused('desk busy',lambda:self.desk.enter(hold('b')));self.run_until(self.t+1,lambda *_:'released');self.assertEqual(len(self.desk.entries()[0]),1)
        os.close(fd);self.assertFalse(self.desk.done(name,(*entry[:2],9)));self.run_until(self.t+1,lambda *_:'replay');self.assertEqual(self.desk.entries(),({},0));self.assertEqual((self.metrics()['released'],self.metrics()['replay']),(0,1))
    def test_an_entry_that_is_gone_does_not_stop_the_desk(self):
        self.desk.enter(hold());self.desk.enter(hold('job-2'));name=next(n for n,x in self.desk.entries()[0].items() if x[1][2]=='job-1')
        def answer(job,at):
            if job=='job-1' and (self.path/name).exists():(self.path/name).unlink() # somebody else took it away meanwhile
            return 'released'
        self.assertEqual(self.run_until(1100,answer)['released'],1);self.assertEqual((self.desk.entries(),self.metrics()['waiting']),(({},0),0))
        self.assertFalse(self.desk.done(name,(None,('t','s','job-1',1),2000)))
    def test_never_replaces_a_file_and_removes_leftovers(self):
        (self.path/'.part-dead').write_text('{');self.desk.enter(hold());self.assertNotIn('.part-dead',os.listdir(self.path));name=next(iter(self.desk.entries()[0]))
        with self.assertRaises(FileExistsError):self.desk._write(name,b'x')
        self.assertEqual(len(self.desk.entries()[0]),1)
    def test_crash_and_new_start_go_on(self):
        self.desk.enter(hold('a'));self.desk.enter(hold('b'));real=self.desk.done
        def crash(name,entry):raise KeyboardInterrupt
        self.desk.done=crash # the money is back, the process dies before it notes that
        with self.assertRaises(KeyboardInterrupt):self.run_until(1100,lambda *_:'released')
        self.desk.done=real;self.assertEqual(len(self.desk.entries()[0]),2);again=Desk(self.path,'a13')
        self.run_until(self.t+1,lambda *_:'replay',again);again.close();self.assertEqual(self.metrics()['replay'],2);self.assertEqual(self.metrics()['waiting'],0)
    def test_totals_survive_a_start_and_name_nobody(self):
        self.desk.enter(hold('secret-job',tenant='secret-tenant'));self.run_until(1001,lambda *_:'released');self.desk.enter(hold('b'));self.run_until(self.t+1,lambda *_:'released')
        self.assertEqual((self.metrics()['released'],self.metrics()['starts']),(2,2));self.assertNotIn('secret',(self.path/'metrics.json').read_text())
        (self.path/'metrics.json').write_text('[');self.run_until(self.t+1);self.assertEqual(self.metrics()['starts'],1)
    def test_one_desk(self):
        self.assertTrue(self.desk.alone());code="import sys\nfrom internal.runtime.a13_hold_desk import Desk\nsys.exit(0 if Desk(sys.argv[1],'a13').alone() else 7)"
        run=lambda:subprocess.run([sys.executable,'-B','-c',code,str(self.path)]).returncode
        self.assertEqual(run(),7);os.close(self.desk._lock);self.assertEqual(run(),0)
    def test_many_holds_share_the_same_limits(self):
        for i in range(120):self.desk.enter(hold('j'+str(i),lease=1100+i*13))
        self.run_until(1000+7200,lambda job,at:'unconfirmed' if (int(at)+int(job[1:]))%3 else 'stopped')
        times=[t for t,_ in self.rounds];self.assertTrue(all(b-a>=5 for a,b in zip(times,times[1:])));self.assertLessEqual(max(len(x) for _,x in self.rounds),50)
        self.assertEqual({j for _,x in self.rounds for j in x},{'j'+str(i) for i in range(120)});self.assertEqual(self.metrics()['waiting'],120);self.assertGreater(self.metrics()['oldestSecondsAfterLease'],7000)
    def test_a_day_with_fifty_waiting_holds(self):
        for i in range(50):self.desk.enter(hold('j'+str(i),lease=1007+i*997))
        self.run_until(1000+86400);self.assertLessEqual(len(self.rounds),1441+50*5)
    def test_new_entry_is_seen_within_one_poll(self):
        self.desk.enter(hold('a',lease=10**6));state=[]
        def answer(job,at):
            if at>=1060 and not state:state.append(at);self.desk.enter(hold('late',lease=10**6))
            return 'stopped'
        self.run_until(1200,answer);self.assertLessEqual(min(t for t,x in self.rounds if 'late' in x),state[0]+60)
if __name__=='__main__':unittest.main()
