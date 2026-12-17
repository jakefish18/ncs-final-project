const puppeteer = require("puppeteer")

async function botLogin() {
    const browser = await puppeteer.launch({
        headless: true,
        executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || '/usr/bin/chromium',
        args: [
          '--no-sandbox',
          '--headless',
          '--disable-gpu',
          '--disable-dev-shm-usage',
      ],
    });
  
    const page = await browser.newPage();
  
    await page.goto('http://app.local:3000/login', { waitUntil: 'networkidle2' });
  
    await page.type('#username', 'admin');
    await page.type('#password', 'SUperDUdPDPDpDPSecretPasdp_!');
    await page.click('button[type="submit"]');
    
    await page.goto('http://app.local:3000/login', { waitUntil: 'load', timeout: 60000 });

  
    const cookies = await page.cookies();

    const sessionCookie = cookies.find(cookie => cookie.name === 'connect.sid');
  
    await browser.close();
  
    return sessionCookie ? sessionCookie.value : null;
  }

async function visitWithSession(url, sess) {
    if(!url){
      return
    }
    if (!sess) {
      console.error('Failed to get session cookie')
      return
    }
  
    const browser = await puppeteer.launch({
        executablePath: process.env.PUPPETEER_EXECUTABLE_PATH || '/usr/bin/chromium',
        args: [
          '--no-sandbox',
          '--headless',
          '--disable-gpu',
          '--disable-dev-shm-usage',
      ],
    });
  
    const page = await browser.newPage();

    await page.setCookie({
      name: 'connect.sid',
      value: sess,
      domain: 'app.local',
      path: '/',
      httpOnly: false,
      SameSite: 'Lax',
    });
  
    try {
        await page.goto(url, { waitUntil: 'load' });

        await new Promise(resolve => setTimeout(resolve, 5000));
    
        console.log(`Bot successfully visited: ${url}`);

        await browser.close();

      } catch (error) {
        console.error(`Error visiting ${url}:`, error);
      }
    
}

module.exports = {botLogin, visitWithSession}