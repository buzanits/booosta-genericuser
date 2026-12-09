<?php
namespace booosta\genericuser;
use \booosta\Framework as b;
b::init_module('genericuser');

class Genericuser extends \booosta\base\Module
{ 
  use moduletrait_genericuser;

  protected $valid;
  protected $user_type = 'user';
  public $authenticator;
  protected $id, $username, $password;
  protected $settings;
  

  public function __construct($username = null, $password = null, $param = [])
  {
    parent::__construct();

    $this->before_construct($username, $password, $param);

    #\booosta\debug(\booosta\Framework::$classmap);
    #\booosta\debug($param);

    $this->authenticator = $this->make_authenticator();

    // username = null means cookie authentication
    if($username === null):
      $username = $this->authenticate_cookie();
      $authenticated = $username !== false;
    elseif(!$this->login_throttle_enter($username)):
      // too many attempts: the credentials are not even checked, so a correct password does not help during the lockout
      $authenticated = false;
    else:
      if($param['login_param_1']) $authenticated = $this->authenticate($username, $password, $param['login_param_1']);
      else $authenticated = $this->authenticate($username, $password);

      if($authenticated) $this->login_throttle_success($username);
    endif;

    if(is_callable([$this, 'make_privileges'])) $this->privileges = $this->make_privileges();

    if($authenticated):
      $this->valid = true;

      $this->id = $this->authenticator->get_id($username);
      $this->username = $username;
      $this->password = $password;
      $this->settings = $this->authenticator->get_settings($username);

      $this->after_auth_success();
    else:
      $this->valid = false;
      $this->error($this->authenticator);
      $this->after_auth_failure();

      #$_SESSION['login_failure'] = true;
    endif;

    #\booosta\debug('this:'); \booosta\debug(get_class($this));

    // save user in session, but without the DB object (it will be invalid after the actual script has run)
    if($authenticated && $param['save_in_session'] !== false):
      #$this->debug_id = uniqid();
      $userobj = clone $this;
      $userobj->DB = null;
      $userobj->parentobj = null;
      $userobj->topobj = null;

      if(is_object($userobj->authenticator)):
        $userobj->authenticator->DB = null;
        $userobj->authenticator->parentobj = null;
        $userobj->authenticator->topobj = null;
      endif;

      if(is_object($userobj->privileges)):
        $userobj->privileges->DB = null;
        $userobj->privileges->parentobj = null;
        $userobj->privileges->topobj = null;
      endif;

      // new session ID after successful authentication (prevents session fixation); the old session is deleted
      if(session_status() === PHP_SESSION_ACTIVE && !headers_sent()) session_regenerate_id(true);

      $_SESSION['AUTH_USER'] = serialize($userobj);
      #\booosta\debug($userobj);
    endif;

    // save login cookie
    if($authenticated && $param['store_logincookie']):
      // new random secret on every login; only its hash is stored in the DB
      $secret = bin2hex(random_bytes(32));
      $this->authenticator->store_logincookie($this->username, $secret);
      setcookie('loginCredentials', json_encode(['username' => $this->username, 'secret' => $secret]), $this->logincookie_options(time() + 30 * 86400));
    endif;

    $this->after_construct($username, $password, $param);

    if($this->config('LOG_MODE')) $this->log($username, $authenticated);
  }

  public function after_logout()
  {
    #\booosta\debug("after_logout $this->username");
    setcookie('loginCredentials', '', $this->logincookie_options(time() - 86400));
    $this->authenticator->delete_logincookie($this->username);
  }

  // Brute-force protection for password logins. Every attempt is counted before the credentials are checked (under a file
  // lock, so parallel requests cannot exceed the limit). Two counters per client address: one for all attempts from the
  // address and a stricter one for the combination address + username. Only the second one is reset by a successful login.
  // The lockout of a username applies only to the attacking address, so a third party cannot lock out the real user.
  protected $login_window = 900;       // seconds
  protected $login_max_ip = 30;        // attempts per address within the window
  protected $login_max_user = 5;       // attempts per address and username within the window

  // Returns false if the attempt is not allowed. Fails closed if the state file cannot be used.
  protected function login_throttle_enter($username)
  {
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    $name = is_scalar($username) ? mb_strtolower((string)$username) : '';

    if(!$this->login_throttle_hit('ip|' . $ip, $this->login_max_ip)) return false;
    return $this->login_throttle_hit('user|' . $ip . '|' . $name, $this->login_max_user);
  }

  // After a successful login the user counter is cleared and the attempt is not counted against the address.
  protected function login_throttle_success($username)
  {
    $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    $name = is_scalar($username) ? mb_strtolower((string)$username) : '';

    @unlink($this->login_throttle_file('user|' . $ip . '|' . $name));
    $this->login_throttle_unhit('ip|' . $ip);
  }

  // The state files live in ../tmp/ (relative to the htdocs directory), because sys_get_temp_dir() is not writable on the
  // production server. __DIR__ is htdocs/vendor/booosta/genericuser/src, so dirname(__DIR__, 5) is the parent of htdocs.
  protected function login_throttle_file($key)
  {
    return sys_get_temp_dir() . '/tmp/kz_login_' . hash('sha256', $key);
  }

  protected function login_throttle_hit($key, $max)
  {
    $fh = @fopen($this->login_throttle_file($key), 'c+');
    if(!$fh) return false;

    $ok = false;
    if(flock($fh, LOCK_EX)):
      $now = time();
      $times = [];
      foreach(explode("\n", (string)stream_get_contents($fh)) as $t)
        if((int)$t > $now - $this->login_window) $times[] = (int)$t;

      // blocked attempts are not recorded, so the lockout ends $login_window seconds after the last allowed attempt
      if(count($times) < $max):
        $times[] = $now;
        $ok = true;
      endif;

      ftruncate($fh, 0);
      rewind($fh);
      fwrite($fh, implode("\n", $times));
      fflush($fh);
      flock($fh, LOCK_UN);
    endif;

    fclose($fh);
    return $ok;
  }

  // removes the most recent entry
  protected function login_throttle_unhit($key)
  {
    $fh = @fopen($this->login_throttle_file($key), 'c+');
    if(!$fh) return;

    if(flock($fh, LOCK_EX)):
      $times = array_filter(explode("\n", (string)stream_get_contents($fh)), 'strlen');
      array_pop($times);

      ftruncate($fh, 0);
      rewind($fh);
      fwrite($fh, implode("\n", $times));
      fflush($fh);
      flock($fh, LOCK_UN);
    endif;

    fclose($fh);
  }

  protected function logincookie_options($expires)
  {
    $https = !empty($_SERVER['HTTPS']) && strtolower($_SERVER['HTTPS']) !== 'off';
    return ['expires' => $expires, 'path' => '/', 'secure' => $https, 'httponly' => true, 'samesite' => 'Lax'];
  }


  public function is_valid() { return $this->valid; }
  protected function before_construct($username, $password, $param) {}
  protected function after_construct($username, $password, $param) {}
  protected function after_auth_success() {}
  protected function after_auth_failure() {}

  protected function make_authenticator() { return $this->makeInstance('DB_Authenticator'); }
  protected function authenticate($username, $password, $param = []) { return $this->authenticator->authenticate($username, $password, $param); }
  protected function authenticate_cookie() { return $this->authenticator->authenticate_cookie(); }

  public function member_of($group)
  {
    if(!is_numeric($group)) $group = $this->DB->query_value("select id from usergroup where name='$group'");
    return $this->get_usergroup() == $group;
  }

  protected function log($username, $success)
  {
    $obj = $this->makeDataobject('log_login');
    if(!is_object($obj)) return;

    $obj->set('user', $username);
    $obj->set('time', date('Y-m-d H:i:s'));
    $obj->set('ip', $_SERVER['REMOTE_ADDR']);
    $obj->set('success', $success ?: 0);
    $obj->set('usertype', $this->user_type);

    $obj->insert();
  }

  public function get_user_type() { return $this->user_type; }
  public function get_username() { return $this->username; }
  public function get_id() { return $this->id; }
  public function get_usersettings() { return $this->settings; }

  public function get_usersetting($key)
  {
    $settings = $this->get_usersettings();
    return $settings[$key];
  }
}
