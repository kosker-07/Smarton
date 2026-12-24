"""The hold desk without a database: durability, restart, limits. Clocks move only here."""
import errno,json,os,subprocess,sys,tempfile,unittest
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
        for name in ('write','fsync','rename'):
            with patch.object(m.os,name,side_effect=OSError(errno.ENOSPC,'full')):self.refused('desk write',lambda:self.desk.enter(hold()))
            self.assertEqual(os.listdir(self.path),[])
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
        for word in ('released','replay','claimed'):
            self.desk.enter(hold());total=self.run_until(self.t+1,lambda *_:word);self.assertEqual(self.desk.entries(),({},0));self.assertEqual(total[word],1)
        for word in ('stopped','unconfirmed','busy','late'):
            self.desk.enter(hold());self.run_until(self.t+1,lambda *_:word);self.assertEqual(len(self.desk.entries()[0]),1)
    def test_entry_before_its_hold_is_kept_until_the_lease_is_over(self):
        # Asked before the hold exists, then the hold is made: it is still given back.
        self.desk.enter(hold(lease=1100));self.run_until(1400,lambda job,at:'missing' if at<1050 else 'stopped' if at<1101 else 'released');self.assertEqual(self.metrics()['released'],1)
        # Never made: it ends as missing, but only after the lease and the longest statement are over.
        self.rounds=[];self.desk.enter(hold('never',lease=1500));self.run_until(1900,lambda *_:'missing');self.assertEqual(self.metrics()['missing'],1);self.assertGreaterEqual(self.rounds[-1][0],1560)
    def test_crash_and_new_start_go_on(self):
        self.desk.enter(hold('a'));self.desk.enter(hold('b'));real=self.desk.done
        def crash(name):raise KeyboardInterrupt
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
