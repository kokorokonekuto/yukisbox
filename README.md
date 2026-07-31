## yukisbox
A file storing "service", just like [0x0.st](https://0x0.st)

### Description
yukisbox is like (like 0x0.st) where you can upload files and
later download them, but it's much smaller, and only suitable
for small capacity of uses.

#### Configuration
To configure, please see the source code of main.go
```txt
	ServerAddress = "localhost:9000" // put your server IP
	IsHttp        = true             // is http only
	MinAge = 15                      // minimum age of the smallest file
	MaxAge = 365                     // maxium age of all files
	MaxSize = 100                    // maximum size of the file to upload (in megabytes)
	MaxSizeLimit = 1024*1024*MaxSize // same as above in bytes
	IsDebugLogging = true            // allow debug logging
	DBMaxOpenConns = 40              // maximum number of concurrent database connections
	MariaDBAddr = "mariadb:mariadb@tcp(address)/database" // mariadb address
```

To upload a file, you can use `curl`

##### Example
* curl: `curl -F'file=@your_file_name' -u username:password host_url`

Any tool, that provides curl alike features (e.g. ability to pass username
and password should just work).
