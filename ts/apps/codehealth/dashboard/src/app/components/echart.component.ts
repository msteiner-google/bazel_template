import {
  AfterViewInit,
  Component,
  ElementRef,
  Input,
  OnChanges,
  OnDestroy,
  SimpleChanges,
  ViewChild,
} from '@angular/core';
import * as echarts from 'echarts';

@Component({
  selector: 'ch-echart',
  standalone: true,
  styles: [
    `
      .chart-host {
        width: 100%;
        min-height: 240px;
      }
    `,
  ],
  template: `
    <div
      #chartContainer
      class="chart-host"
      role="img"
      [attr.aria-label]="ariaLabel"
      [style.height.px]="height"
    ></div>
  `,
})
export class EChartComponent implements AfterViewInit, OnChanges, OnDestroy {
  @Input({ required: true }) options!: echarts.EChartsOption;
  @Input() height = 320;
  @Input() ariaLabel = 'Chart';

  @ViewChild('chartContainer', { static: true })
  private readonly containerRef!: ElementRef<HTMLDivElement>;

  private instance: echarts.ECharts | null = null;
  private resizeObserver: ResizeObserver | null = null;

  ngAfterViewInit(): void {
    const el = this.containerRef.nativeElement;
    this.instance = echarts.init(el);
    if (this.options) {
      this.instance.setOption(this.options, true);
    }

    if (typeof ResizeObserver !== 'undefined') {
      this.resizeObserver = new ResizeObserver(() => {
        this.instance?.resize();
      });
      this.resizeObserver.observe(el);
    }
  }

  ngOnChanges(changes: SimpleChanges): void {
    if (this.instance && changes['options'] && this.options) {
      this.instance.setOption(this.options, true);
    }
    if (this.instance && changes['height']) {
      queueMicrotask(() => this.instance?.resize());
    }
  }

  ngOnDestroy(): void {
    this.resizeObserver?.disconnect();
    this.resizeObserver = null;
    this.instance?.dispose();
    this.instance = null;
  }
}
