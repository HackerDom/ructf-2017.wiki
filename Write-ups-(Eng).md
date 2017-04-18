## C.A.P.T.E.R  
● golang JSON­RPC server (capter)  
● shared key­-value storage (capterka)  
There were two vulnerabilities in the service that were partially interdependent — using one of them made it easier to use the other.  

### LIST
A simple REST­API vulnerability. Required some wit and knowledge of REST (HTTP OPTIONS in particular) or reverse engineering of Go. Either way, once understood how LIST works it was possible to get flags in batches.  
There were several HTTP methods in REST protocol in Capterca (key­-value storage), but the main entrypoint for them was the OPTIONS HTTP method.  

So, if you asked the service which methods it could handle, it honestly showed you: 
Available methods {GET|POST|LIST|OPTIONS|LEN}  

Wow! It had a LIST method, which could return to you the list of all keys in the service. But there was a little difficulty — the service required a query parameter: key  
If you understood that Capter sent encrypted messages by key: $timestamp­$short_id, it would be simple to get the list of the last flag keys:  

`curl ­XLIST http://10.60.N.1:8081/?key=58f359` (first 6 chars of hex of timestamp)

#### Attack:  
Get the list of unique short ids from capterca. For each $short_id you needed to ask Capter about a flag (concatenating one of 5 words ­ types of message).  
#### Defense:  
It was enough to do one of the following:  
1. Generate internal key name without flag_id, or even timestamp.  
2. Patch capterca binary (or use reverse proxy) to disallow using LIST method.  

### Crypto  
Simplified cryptography. The service used a simplified version of Tiny Encryption Algorithm, where:  
1. Number of rounds was 1  
2. All operations were replaced by XOR  
That's why, instead of using 16 chars password, it used just two uint32 numbers, and known plain text (message type). It was very simple to get these two uint32 by using that plain text (you can see it in `sploits/capter/crypto/sploit.go` in repository).  

#### Attack:  
1. You could get all encrypted messages from your local capterca database (it is almost just a text file on disk, especially db log). After that, decrypt messages and get flags.  
2. If you could use previous vuln (LIST), you didn't need to generate so many requests as in simple LIST attack, but just send GET /?id=ID to capterca and decrypt it.  

#### Defense:  
Just use another cryptography, for example, more rounds, different operations, or another algorithm at all.  

***

  
## ElectroHub  
One could obtain a flag from fields giro of user model and hash of order model. 10.60.N.2/order/:order_id  
PHP7 by default allows to pass a string that only starts with a number and contains other characters afterwards for conversion to a number. So passing a string like 12adsad did not lead to a TypeError but only output a PHP Notice.  

It was possible to execute a SQL Injection in the 'SELECT * FROM ' request.  
`OrderItem::get_table_name() . ' where order_id=' . $this­>option['order_id'];`  

One could get rid of this vulnerability adding `declare(strict_types=1)` line that enables strict type checking to the BaseModel.php file.

***

## FoodDispenser  
A RESTful service in Python 3.5.  

### Deep copy
See `services/FoodDispenser/api/api_hub.py#L33` in the repo.

There was a simple logic vulnerability. The deepcopy method didn't work properly for configs, since the `__deepcopy__()` method of the Config class was not overridden.  
So you could just overwrite any data in configs using any POST request.  
Also, it was possible to make POST requests with some values from previous requests made by other users just by not including some fields in the request JSON.  

To fix this you needed to implement `__deepcopy__()`.  

### XSS  
See `services/FoodDispenser/templates/cabinet.html#L41` in the repo.  

There was a template parameter used to insert user data inside a javascript that filled the reviews list on the page with user reviews. The parameter was placed inside single quotes in a `JSON.parse('...')` call. You could include a single quote inside your review comment and inject javascript on the page.  

To remove the vulnerability you could, for example, remove `JSON.parse` (and a carefully hidden dumps call in main.py) and pass the python object into the script as ­is.  

It's not a common practice to use XSS in attack­-defense CTFs since checkers are usually stupid, but we used Selenium to run scripts on pages to make this vulnerability work :) Another difficulty might have been that we have a mind pattern for XSS that involves at least some text input controls on pages. While here we had no controls, just a REST API.  

***

## RedButton
The service was written in C++, using OpenGL to run user­-supplied shaders on GPU.  

The main API consisted of two methods.  
You could upload a new detector which was just a compiled fragment shader with some metadata. Also you could upload a PNG image to be checked with a specified detector.  

Detector was a piece of binary with the following layout:  
```
[shader size][         shader         ][target width][target height]  
   4 bytes    shader size, min 4 bytes    4 bytes        4 bytes    
```

The purpose of the shader was to search for certain patterns in the input image and, if found, output a hard­coded flag as a 8x1 image.  
Specifically, shaders created by the checker searched for crosses of two lines of certain lengths crossing by certain angle and of certain color.  

The service created textures for both input and output of shaders. A custom memory allocator was used to allocate memory for these textures.  
The allocator worked as follows.  
It reserved a 1­-megabyte block of memory and then placed the requested blocks for textures one after another inside that block. The next block was always placed after the previous, even if the previous had already been freed.
When the 1­-megabyte block ended, the allocator ran a garbage collection, merging all freed blocks and started again from the first free space inside the large block.  

#### Attack:  
You could write a simple shader that just copies its input to its output (see services/redbutton/shaders/copy.frag in the repo), and use it to create a detector with gigantic output image size. Then you would use this detector to check a large (exactly of the size of the detector's output) invalid PNG image.  

The service would allocate memory for the input texture, which would not fit at the allocator's current position and instead be placed at the start of the allocator's memory. Then the PNG parser would fail to parse the provided image and wouldn't rewrite the provided memory with anything.  

So, in the output you would get an image that is actually a copy of all recently freed memory in the service. Which in turn contains output textures of checker­-placed shaders. Actually, flags are just clearly visible in plain text inside that output.
  
#### Defense:  
You could patch the service to fail fast when the input image is invalid.  

***

## Settings  
A simple key­-value storage written in GNU COBOL. 
 
### Line too long  
To discover the first vulnerability it was sufficient to enable compiler warnings. With warnings enabled, the compiler gave out the following:  
```
fixsection.cbl: 65: warning: source text after program­text area (column 72)
addapikey.cbl: 59: warning: source text after program­text area (column 72)
getsection.cbl: 60: warning: source text after program­text area (column 72)
```
 
It is an old feature of COBOL: `https://en.wikipedia.org/wiki/COBOL#Code_format` "Program name area 73– Historically up to column 80 for punched cards, it is used to identify the program or sequence the card belongs to"  
So, everything after 72nd symbol of a line is ignored. In current case, the following part of a condition was ignored: and current­-api­key is not equal to default­-api­key That meant that you still could use a key filled with asterisks to access any section.  

### Local admin  
The second vulnerability was due to that in COBOL functions are called by runtime­-computed names. Request handling was implemented in such way that it just called whatever function was passed in the first part of the request, with very weak validation of that function's name. For instance, one could call 'run­-command' function used for local admin mode which allowed to add any api­-key for any section.  

## StarGate  

### Check some data but use others  
Stargate authorization mechanism uses HMAC256 value calculated by raw bytes of transmission name. However internal index use Base64 string representation of this bytes for maintaining uniqueness of transmissions. The question is, are there any Base64 strings that represents the same bytes sequences of the name? The answer is, of course, it depends on implementation. First of all .net implementation ignores `[ \t\n\r]` chars, but this way to exploit was closed by removing all whitespaces in header value. The second way depends on string length and output padding.  


Bolded two bits are insignificant to decoded value. That's why:  
```
> Convert.FromBase64String("TWE=")
byte[2] { 77, 97 }
> Convert.FromBase64String("TWG=")
byte[2] { 77, 97 }
> Convert.FromBase64String("TWH=")
byte[2] { 77, 97 }
```
  
### Buffer over­read  
DirectBitmap class uses unsafe int* pointer to raw pixels however image PixelFormat isn't checked to be 32bpp. This allows to over­read data on unmanaged heap. Data is used later for histogram aka "spectrum" calculation. With some good probability HMAC256 openssl implementation allocated immediately after image data. As a result ones can use histograms statistics in response on image upload requests to brute­force 128 bit of the HMAC key.  