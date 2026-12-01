// Command proctrace-ui is the desktop viewer for proctrace. It shows the
// live process tree and alerts by reading the files the agent writes to
// its data folder (state.json, events.jsonl). It never talks to the agent
// directly and never needs admin rights: to read the data folder, add your
// account to the "proctrace Viewers" group (see the main README).
//
// Built with Wails (https://wails.io): Go backend in app.go, plain
// HTML/CSS/JS frontend in frontend/dist, shown in Microsoft Edge WebView2.
package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

// version is set at build time: wails build -ldflags "-X main.version=v0.6.0".
var version = "dev"

func main() {
	app := NewApp()
	err := wails.Run(&options.App{
		Title:            "proctrace",
		Width:            1360,
		Height:           840,
		MinWidth:         980,
		MinHeight:        600,
		AssetServer:      &assetserver.Options{Assets: assets},
		BackgroundColour: &options.RGBA{R: 15, G: 17, B: 23, A: 1},
		OnStartup:        app.startup,
		Bind:             []interface{}{app},
	})
	if err != nil {
		log.Fatal(err)
	}
}
