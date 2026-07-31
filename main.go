// author: kokorokonekuto
package main

import (
	"bufio"
	"crypto/rand"
	"database/sql"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"net/http"
	"path/filepath"

	"github.com/gin-gonic/gin"
	_ "github.com/go-sql-driver/mysql"
	"golang.org/x/crypto/bcrypt"
)

const (
	ServerAddress = "localhost:9000"
	IsHttp        = true
	MinAge = 15
	MaxAge = 365
	MaxSize = 100
	MaxSizeLimit = 1024*1024*MaxSize
	IsDebugLogging = true
	DBMaxOpenConns = 40
	MariaDBAddr = "mariadb:mariadb@tcp(localhost:3306)/mariadb"

	ErrorString = "\x1b[1;91merror\x1b[1;97m:\x1b[0m"
	OkString    = "\x1b[1;92mok\x1b[1;97m:\x1b[0m"
)

type Response struct {
	Code    int     `json:"code"`
	Message string  `json:"message,omitempty"`
	Url     string  `json:"url,omitempty"`
}

type StatusResponse struct {
	Code           int   `json:"code"`
	TotalUsers     int64 `json:"total_users"`
	TotalFiles     int64 `json:"total_files"`
	TotalDownloads int64 `json:"total_downloads"`
}

type Connection struct {
	db *sql.DB
	allowReg bool
}

func InternalError(ctx *gin.Context) {
	ctx.JSON(500, Response{
		Code: 500,
		Message: "Internal server error",
	})
}

func Error(msg string) {
	fmt.Fprintf(os.Stderr, "%s %s\n", ErrorString, msg)
	os.Exit(1)
}

func DebugError(msg string) {
	if IsDebugLogging {
		fmt.Fprintf(os.Stderr,
			"%s %s\n", ErrorString, msg)
	}
}

func Warn(msg string) {
	fmt.Fprintf(os.Stderr, "\x1b[1;91mwarn\x1b[1;97m:\x1b[0m %s\n", msg)
}

func Ok(msg string) {
	fmt.Printf("%s %s\n", OkString, msg)
}

func ResponseError(ctx *gin.Context, code int, message string) {
	ctx.JSON(code, Response{
		Code: code,
		Message: message,
	})
}

func GetRetaintion(filesize int64) int64 {
	filesize = filesize / 1024 / 1024
	return int64(MinAge + (MinAge - MaxAge) * math.Pow(
		float64(filesize) / MaxSize - 1, 3.0,
	))
}

func (conn *Connection) SaveFromURL(ctx *gin.Context, url string) {
	r, err := http.Get(url)
	if err != nil {
		// Logging these in console is quite useful for debugging
		DebugError(err.Error())
		ResponseError(ctx, 400, "No data was found from the URL")
		return
	}

	if r.StatusCode == 404 {
		ResponseError(ctx, 404, "404 from the provided URL")
		return
	}

	cntLen := r.Header.Get("content-length")
	fileSize, err := strconv.ParseInt(cntLen, 10, 64)
	if err != nil {
		DebugError(err.Error())
		ResponseError(ctx, 400, "No data was found from the URL")
		return
	}

	if fileSize == 0 {
		ResponseError(ctx, 400, "File size must not be 0")
		return
	}

	buf := make([]byte, fileSize)
	n, err := io.ReadFull(r.Body, buf)
	if err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}

	if int64(n) != fileSize {
		DebugError(fmt.Sprintf(
			"Partial data was written, expected: %d, wrote: %d\n",
			fileSize, n))
	}

	filePath := rand.Text() + filepath.Ext(url)
	if _, err := conn.db.Exec(
		"insert into files (name, retaintion) values (?, ?)",
		filePath, GetRetaintion(fileSize),
	); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}

	if err := os.WriteFile("./box/" + filePath, buf, 0666); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}
	var prefix string
	if IsHttp { prefix = "http://" } else { prefix = "https://" }

	ctx.JSON(200, Response{
		Code: 200,
		Message: "ok, uploaded",
		Url: prefix + ServerAddress + "/box/" + filePath,
	})
}

func (conn *Connection) UploadFile(ctx *gin.Context) {	
	// Check users' username and password (password is hashed using bcrypt).
	// If they match, you're allowed to upload files, otherwise server rejects
	// it.
	user, pass, ok := ctx.Request.BasicAuth()
	if !ok {
		ResponseError(ctx, 401, "You're not allowed to access the account")
		return
	}
	rows, err := conn.db.Query("select name,pass from users where name = ?", user)
	if err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}
	defer rows.Close()

	if ok := rows.Next(); !ok {
		ResponseError(ctx, 401, "You're not allowed to access the account")
		return
	}

	var userName, userPass string
	if err := rows.Scan(&userName, &userPass); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}

	err = bcrypt.CompareHashAndPassword(([]byte)(userPass), ([]byte)(pass))
	if user != userName || err != nil {
		DebugError(err.Error())
		ResponseError(ctx, 401,
			"You're not allowed to access this account")
		return
	}

	// curl can send file or can provide an URL which we
	// can download the file from.
	file, err := ctx.FormFile("file")
	if err != nil {
		url := ctx.PostForm("url")
		if url != "" {
			conn.SaveFromURL(ctx, url)
			return
		}
		DebugError(err.Error())
		ResponseError(ctx, 400, "Bad file format")
		return
	}

	// Limit file size to at maximum 100MB
	if file.Size > MaxSizeLimit {
		ResponseError(ctx, 413,
			"File size is too big, maximum size is 100MB")
		return
	}

	filename := rand.Text() + filepath.Ext(file.Filename)
	dst := filepath.Join("./box/", filename)

	fileSize := file.Size / 1024 / 1024
	retaintionPeriod := int64(MinAge + (MinAge - MaxAge) * math.Pow(
		float64(fileSize) / MaxSize - 1, 3.0,
	))

	if _, err := conn.db.Exec(
		"insert into files (name, uploaded_by, retaintion) values (?, ?, ?);",
		filename, userName, retaintionPeriod,
	); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
	}

	// fmt.Printf("url: %s\n", ctx.Request.Host)
	ctx.SaveUploadedFile(file, dst)
	url := "http://" + ctx.Request.Host + "/box/" + filename
	ctx.JSON(201, Response{
		Code: 201,
		Message: "okay, uploaded",
		Url: url,
	})
}

func (conn *Connection) DownloadFile(ctx *gin.Context) {
	file, ok := ctx.Params.Get("file")
	if !ok {
		ResponseError(ctx, 404, "no file was found")
		return
	}
	var retaintion int
	err := conn.db.QueryRow(
		"select retaintion from files where name = ?;",
		file,
	).Scan(&retaintion)
	if err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}
	retainTime := time.Now().Add(time.Hour * 24 * time.Duration(retaintion))
	path := filepath.Join("./box/", file)
	if time.Now().Equal(retainTime) || time.Now().After(retainTime) {
		// Ignore deletion errors
		conn.db.Exec("delete from files where name = ?;", file)
		os.Remove(path)
		ResponseError(ctx, 404, "file not not found")
		return
	}

	var totalDownloads int64
	if err := conn.db.QueryRow(
		"select total_downloads from stats",
	).Scan(&totalDownloads); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}

	totalDownloads += 1
	if _, err := conn.db.Exec(
		"update stats set total_downloads = ?",
		totalDownloads,
	); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}
	ctx.FileAttachment(path, file)
}

func (conn *Connection) Status(ctx *gin.Context) {
	rows, _ := conn.db.Query(
		"select total_users,total_files,total_downloads from stats",
	)
	defer rows.Close()

	var totalUsers, totalFiles, totalDownloads int64
	if !rows.Next() { return }
	if err := rows.Scan(
		&totalUsers, &totalFiles, &totalDownloads,
	); err != nil {
		DebugError(err.Error())
		InternalError(ctx)
		return
	}

	ctx.JSON(200, StatusResponse{
		Code: 200,
		TotalUsers: totalUsers,
		TotalFiles: totalFiles,
		TotalDownloads: totalDownloads,
	})
}

func InitializeDBConn(conn *Connection) {
	var err error
	conn.db, err = sql.Open("mysql", MariaDBAddr)
	if err != nil {
		Error(err.Error())
	}

	conn.db.SetMaxOpenConns(DBMaxOpenConns)
	conn.db.SetConnMaxLifetime(time.Minute * 3)
}

func CreateAllTables(conn *Connection) {
	if _, err := conn.db.Exec(
		`create table if not exists files (
                      id bigint primary key auto_increment,
                      name varchar(20) not null,
                      uploaded_by varchar(20) not null,
                      retaintion int
                 )`,
	); err != nil {
		Error(err.Error())
	}
	if _, err := conn.db.Exec(
		`create table if not exists stats (
                      total_files bigint default 0 not null,
                      total_downloads bigint default 0 not null,
                      total_users int default 0 not null
                 )`,
	); err != nil {
		Error(err.Error())
	}
	if _, err := conn.db.Exec(
		`create table if not exists users (
                      id int primary key auto_increment,
                      name varchar(20) not null,
                      pass varchar(20) not null,
                      creation_date datetime default current_timestamp
                )`,
	); err != nil {
		Error(err.Error())
	}

	var totalFilesSQLCount int
	if err := conn.db.QueryRow(
		"select count(total_files) from stats",
	).Scan(&totalFilesSQLCount); err != nil {
		Error(err.Error())
	}

	if totalFilesSQLCount == 0 {
		if _, err := conn.db.Exec(
			`insert into stats values ()`,
		); err != nil {
			Error(err.Error())
		}
	}

	Ok("all tables are initialized")
}

func (conn *Connection) RegisterAccount(ctx *gin.Context) {
	if !conn.allowReg {
		ResponseError(ctx, 401,
			"Sorry, account registration is currenly not allowed")
		return
	}
	user := ctx.Request.Header.Get("username")
	pass := ctx.Request.Header.Get("password")

	if len(user) == 0 || len(pass) == 0 {
		ResponseError(ctx, 400,
			"Either username or password is missing")
		return
	}

	if len(user) > 20 {
		ResponseError(ctx, 400, "Provided username is too long")
		return
	}
	if len(pass) > 20 {
		ResponseError(ctx, 400,
			"Don't give me a password longer than 20 characters")
		return
	}
	for i := range len(user) {
		if unicode.IsPunct(rune(user[i])) {
			ResponseError(ctx, 400,
				"Invalid character in the username field")
			return
		}
	}

	hashedPass, err := bcrypt.GenerateFromPassword(([]byte)(pass), 10)
	if err != nil {
		DebugError(err.Error())
		InternalError(ctx)
	}
	conn.db.Exec(
		"insert into users (name, pass) values (?, ?)",
		user, hashedPass,
	)
	ctx.JSON(201, Response{
		Code: 201,
		Message: "An account has been created",
	})
}

type User struct {
	id     int64
	name   string
	pass   sql.NullString
	creation_date string
}

func (conn *Connection) ListAllUsers() ([]User, error) {	
	rows, err := conn.db.Query(
		"select id,name,pass,creation_date from users",
	)
	if err != nil {
		return nil, err
	}

	defer rows.Close()
	var users []User
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.id, &user.name, &user.pass,
			&user.creation_date,
		); err != nil {
			return nil, err
		}
		users = append(users, user)
	}	
	return users, nil
}

func (conn *Connection) RegisterAccountCU() {
	r := bufio.NewReader(os.Stdin)
	fmt.Print("Enter the username: ")
	name, _ := r.ReadString('\n')
	fmt.Print("Enter the password: ")
	pass, _ := r.ReadString('\n')

	row := conn.db.QueryRow("select name from users where name = ?", name)
	var username string
	if err := row.Scan(&username); err == nil {
		Error(fmt.Sprintf("account '%s' already exists", username))
	}

	pass = strings.Trim(strings.Trim(pass, "\n"), "\r\n")
	hashedPass, err := bcrypt.GenerateFromPassword([]byte(pass), 10)
	if err != nil {
		Error(err.Error())
	}

	name = strings.Trim(strings.Trim(name, "\n"), "\r\n")
	if _, err := conn.db.Exec(
		"insert into users (name, pass) values (?, ?)",
		name, string(hashedPass),
	); err != nil {
		Error(err.Error())
	}

	Ok(fmt.Sprintf("user %s was added", name))
}

func (conn *Connection) DeleteAccount(name string) {
	var id int64
	if err := conn.db.QueryRow(
		"select id from users where name = ?", name,
	).Scan(&id); err != nil {
		Error(err.Error())
	}

	rows, err := conn.db.Query(
		"select name from files where uploaded_by = ?",
		name,
	);
	if err != nil { Error(err.Error()) }
	defer rows.Close()

	var files []string
	for rows.Next() {
		var file string
		if err := rows.Scan(&file); err != nil {
			Error(err.Error())
		}
		files = append(files, file)
	}

	if len(files) == 0 {
		fmt.Printf("note: no files exists with user: %s\n", name)
	}

	for i := 0; i < len(files); i += 1 {
		if err := os.Remove("./box/" + files[i]); err == nil {
			Ok(fmt.Sprintf("ok: deleted %s", files[i]))
		}
	}

	// Delete the user account
	if _, err := conn.db.Exec(
		"delete from users where name = ?", name,
	); err != nil {
		Error(err.Error())
	}

	// Remove all non-existence entries of files
	if _, err := conn.db.Exec(
		"delete from files where uploaded_by = ?", name,
	); err != nil {
		Error(err.Error())
	}

	Ok(fmt.Sprintf("User %s is deleted from the table", name))
}

func (conn *Connection) PrintStatus() {
	rows, err := conn.db.Query(
		"select total_files,total_downloads,total_users from stats",
	)
	if err != nil {
		Error(err.Error())
	}
	defer rows.Close()
	
	rows.Next()

	var totalFiles, totalDownloads, totalUsers int64
	if err := rows.Scan(
		&totalFiles, &totalDownloads,
		&totalUsers,
	); err != nil {
		Error(err.Error())
	}

	fmt.Printf("files: %d, downloads: %d, users: %d\n", totalFiles,
		totalDownloads, totalUsers)
}

func (conn *Connection) PrintUploadedFiles() {
	rows, err := conn.db.Query(
		"select id,name,retaintion from files",
	)
	if err != nil {
		Error(err.Error())
	}
	defer rows.Close()
	
	once := false
	for rows.Next() {
		var id, retaintion int64
		var name string
		if err := rows.Scan(
			&id, &name, &retaintion,
		); err != nil {
			Error(err.Error())
		}

		if !once {			
			fmt.Printf("%-8s %-10s %-4s\n", "ID", "Retaintion", "Name")
			fmt.Println("-------------------------")
			once = true
		}
		fmt.Printf("%-8d %-10d %s\n", id, retaintion, name)
	}
}

func PrintHelp() {
	fmt.Printf(`
  Note: Options can be prefixed with either
  single '-' (dash) or '--' double-dash.

  users      -- List the number of users
  passhash   -- Allow to display password hash (with --users)
  register   -- Register an account
  deluser    -- Delete an user from the table
  status     -- Show the status of different usage
  files      -- Display all the files that were uploaded
  help       -- Show this help menu
`)
}

// List all users from here
func main() {
	usersFlag := flag.Bool("users", false, "List the number of users")
	passHash := flag.Bool("passhash", false, "Allow to display password hash")
	registerFlag := flag.Bool("register", false, "Register an account")
	deleteFlag := flag.String("deluser", "", "Delete a user from the table")
	statusFlag := flag.Bool("status", false, "Show the status of different usage")
	filesFlag := flag.Bool(
		"files", false, "Display all the files was uploaded in the database",
	)
	initFlag := flag.Bool(
		"init", false, "Initializes all tables by creating them")
	helpFlag := flag.Bool("help", false, "Show this help menu")

	flag.Parse()

	if *helpFlag {
		PrintHelp()
		os.Exit(0);
	}

	gin.SetMode(gin.ReleaseMode)

	router := gin.Default()
	conn := Connection{}
	InitializeDBConn(&conn)
	
	if *usersFlag {
		users, err := conn.ListAllUsers()
		if err != nil {
			panic(err)
		}

		if len(users) == 0 {
			Error("No users are in the database")
		}

		if *passHash {
			fmt.Printf("%-5s %-19s Creation Date       Pass\n",
				"ID", "Name",
			)
			fmt.Println("---------------------------------------------------")
			for _, user := range users {
				var pass string
				if user.pass.Valid {
					pass = user.pass.String
				} else {
					pass = "NULL"
				}
				fmt.Printf(
					"%-5d %-19s %s %s\n",
					user.id, user.name,
					user.creation_date, pass,
				)
			}
		} else {
			fmt.Printf("%-5s %-19s Creation Date\n", "ID", "Name")
			fmt.Println("----------------------------------------------")
			for _, user := range users {
				fmt.Printf(
					"%-5d %-19s %s\n",
					user.id, user.name,
					user.creation_date,
				)
			}
		}
		return
	}

	if *registerFlag {
		conn.RegisterAccountCU()
		return
	}

	if *deleteFlag != "" {
		conn.DeleteAccount(*deleteFlag)
		return
	}

	if *statusFlag {
		conn.PrintStatus()
		return
	}

	if *filesFlag {
		conn.PrintUploadedFiles()
		return
	}

	if *initFlag {
		CreateAllTables(&conn);
		return
	}
	
	router.LoadHTMLFiles("index.html")
	router.Static("/asset", "./asset");

	conn.allowReg = true

	router.GET("/", func(ctx *gin.Context) {
		ctx.HTML(200, "index.html", nil)
	});
	router.NoRoute(func(ctx *gin.Context) {
		ctx.JSON(404, Response{
			Code: 404,
			Message: "no data",
		})
	})

	router.GET("/box/:file", conn.DownloadFile)
	router.POST("/api/upload", conn.UploadFile);
	router.POST("/api/register", conn.RegisterAccount);
	router.GET("/api/status", conn.Status)

	Ok(fmt.Sprintf("Server is running at %s", ServerAddress))
	if err := router.Run(ServerAddress); err != nil {
		panic(err)
	}
}
